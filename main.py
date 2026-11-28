"""Telegram userbotni boshqarish paneli (FastAPI + Telethon + aiogram)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import random
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

from aiogram import Bot, Dispatcher, types
from aiogram.client.default import DefaultBotProperties
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.filters import Command
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel
from telethon import TelegramClient, errors
from telethon.sessions import StringSession
from telethon.tl.types import Channel, Chat

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("panel")

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DATA_FILE = BASE_DIR / "data.json"
MAX_INIT_DATA_AGE = 24 * 60 * 60
TRIAL_SECONDS = 3 * 24 * 60 * 60
DAILY_SECONDS = 24 * 60 * 60
MAX_PHOTO_GROUPS = 40


# ---------------------------------------------------------------------------
# Sozlamalar
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Config:
    api_id: int
    api_hash: str
    bot_token: str
    webapp_url: str
    fernet: Fernet
    allowed_ids: frozenset[int] | None
    admin_ids: frozenset[int] | None
    daily_price: int


def load_config() -> Config:
    load_dotenv(BASE_DIR / ".env")

    api_id_raw = os.getenv("API_ID", "").strip()
    api_hash = os.getenv("API_HASH", "").strip()
    bot_token = os.getenv("BOT_TOKEN", "").strip()
    webapp_url = os.getenv("WEBAPP_URL", "").strip()
    fernet_key = os.getenv("FERNET_KEY", "").strip()
    allowed_raw = os.getenv("ALLOWED_IDS", "").strip()
    admin_raw = os.getenv("ADMIN_IDS", "").strip()
    price_raw = os.getenv("DAILY_PRICE", "1490").strip()

    required = {
        "API_ID": api_id_raw,
        "API_HASH": api_hash,
        "BOT_TOKEN": bot_token,
        "WEBAPP_URL": webapp_url,
        "FERNET_KEY": fernet_key,
    }
    missing = [name for name, value in required.items() if not value]
    if missing:
        raise RuntimeError(
            ".env faylida quyidagi o'zgaruvchilar to'ldirilmagan: " + ", ".join(missing)
        )

    parsed_url = urlparse(webapp_url)
    if parsed_url.scheme != "https" or not parsed_url.netloc:
        raise RuntimeError(
            "WEBAPP_URL to'liq HTTPS manzil bo'lishi kerak, masalan: https://panel.example.com/"
        )
    if parsed_url.path not in ("", "/"):
        raise RuntimeError(
            "WEBAPP_URL ilova ildiziga qarashi kerak: https://panel.example.com/ "
            "(index.html faqat '/' manzilida beriladi)"
        )

    try:
        api_id = int(api_id_raw)
    except ValueError:
        raise RuntimeError("API_ID faqat butun son bo'lishi kerak.") from None

    try:
        fernet = Fernet(fernet_key.encode("utf-8"))
    except (ValueError, TypeError):
        raise RuntimeError(
            "FERNET_KEY noto'g'ri. Yangi kalitni yaratib, .env ga yozing."
        ) from None

    def parse_ids(raw: str, name: str) -> frozenset[int] | None:
        if not raw:
            return None
        try:
            parsed = frozenset(int(item.strip()) for item in raw.split(",") if item.strip())
        except ValueError:
            raise RuntimeError(
                f"{name} faqat vergul bilan ajratilgan butun sonlar bo'lishi kerak."
            ) from None
        return parsed or None

    try:
        daily_price = int(price_raw)
    except ValueError:
        raise RuntimeError("DAILY_PRICE butun son bo'lishi kerak.") from None
    if daily_price < 1:
        raise RuntimeError("DAILY_PRICE kamida 1 bo'lishi kerak.")

    return Config(
        api_id=api_id,
        api_hash=api_hash,
        bot_token=bot_token,
        webapp_url=webapp_url,
        fernet=fernet,
        allowed_ids=parse_ids(allowed_raw, "ALLOWED_IDS"),
        admin_ids=parse_ids(admin_raw, "ADMIN_IDS"),
        daily_price=daily_price,
    )


config = load_config()


# ---------------------------------------------------------------------------
# Xavfsizlik: Telegram WebApp initData tasdiqlash
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WebAppIdentity:
    id: int
    username: str | None = None
    first_name: str | None = None


def verify_init_data(init_data: str) -> WebAppIdentity | None:
    """initData imzosini tekshirib, foydalanuvchi ma'lumotlarini qaytaradi."""
    if not init_data:
        return None
    try:
        pairs = parse_qsl(init_data, keep_blank_values=True)
        received_hash = dict(pairs).get("hash", "")
        if not received_hash:
            return None

        check_string = "\n".join(
            f"{key}={value}" for key, value in sorted(pairs) if key != "hash"
        )
        secret_key = hmac.new(
            b"WebAppData", config.bot_token.encode("utf-8"), hashlib.sha256
        ).digest()
        expected_hash = hmac.new(
            secret_key, check_string.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected_hash, received_hash):
            return None

        fields = dict(pairs)
        auth_date = int(fields.get("auth_date", "0"))
        if abs(datetime.now(tz=timezone.utc).timestamp() - auth_date) > MAX_INIT_DATA_AGE:
            return None

        user = json.loads(fields.get("user", "{}"))
        return WebAppIdentity(
            id=int(user["id"]),
            username=str(user.get("username") or "") or None,
            first_name=str(user.get("first_name") or "") or None,
        )
    except (ValueError, KeyError, TypeError, json.JSONDecodeError, UnicodeError):
        return None


async def current_user(request: Request) -> int:
    identity = verify_init_data(request.headers.get("X-Init-Data", ""))
    if identity is None:
        raise HTTPException(
            status_code=401,
            detail="Telegram ma'lumotlari tasdiqlanmadi. Ilovani Telegram ichida oching.",
        )
    if config.allowed_ids is not None and identity.id not in config.allowed_ids:
        raise HTTPException(
            status_code=403,
            detail="Bu ilovadan foydalanishga ruxsat yo'q. Administratorga murojaat qiling.",
        )
    await remember_identity(identity)
    return identity.id


# ---------------------------------------------------------------------------
# Saqlash: data.json (faqat shifrlangan sessiya)
# ---------------------------------------------------------------------------

_data: dict[str, Any] = {"users": {}}
_data_lock = asyncio.Lock()


def load_data() -> dict[str, Any]:
    if not DATA_FILE.exists():
        return {"users": {}}
    try:
        with DATA_FILE.open("r", encoding="utf-8") as file:
            raw = json.load(file)
    except (OSError, json.JSONDecodeError):
        logger.error("data.json o'qilmadi; bo'sh holat ishlatiladi")
        return {"users": {}}
    if not isinstance(raw, dict) or not isinstance(raw.get("users"), dict):
        return {"users": {}}
    return raw


def save_data_locked() -> None:
    """_data_lock ushlab turilganda chaqiriladi."""
    temp_file = DATA_FILE.with_name(DATA_FILE.name + ".tmp")
    with temp_file.open("w", encoding="utf-8") as file:
        json.dump(_data, file, ensure_ascii=False, indent=2)
        file.flush()
        os.fsync(file.fileno())
    os.replace(temp_file, DATA_FILE)


def get_user(user_id: int) -> dict[str, Any]:
    return _data.setdefault("users", {}).setdefault(str(user_id), {})


def read_user(user_id: int) -> dict[str, Any]:
    record = _data.get("users", {}).get(str(user_id))
    return record if isinstance(record, dict) else {}


def require_session(user_id: int) -> dict[str, Any]:
    record = read_user(user_id)
    if not record.get("session"):
        raise HTTPException(status_code=401, detail="Avval Telegram hisobingizga kiring.")
    return record


def log_error(context: str, exc: BaseException) -> None:
    """Faqat xatolik sinfini yozadi: telefon, kod, parol va sessiya hech qachon loglanmaydi."""
    logger.error("%s: %s", context, type(exc).__name__)


# ---------------------------------------------------------------------------
# Obuna, balans va admin huquqlari
# ---------------------------------------------------------------------------

BLOCK_MESSAGE = (
    "3 kunlik bepul muddat tugadi yoki balansingiz yetarli emas. "
    "Xabar yuborishni davom ettirish uchun admin bilan bog'laning va balansingizni to'ldiring."
)


async def remember_identity(identity: WebAppIdentity) -> None:
    """Ism/username va obuna maydonlarini birinchi so'rovdayoq saqlaydi."""
    async with _data_lock:
        record = get_user(identity.id)
        changed = False
        username = identity.username or ""
        first_name = identity.first_name or ""
        if record.get("username") != username:
            record["username"] = username
            changed = True
        if record.get("first_name") != first_name:
            record["first_name"] = first_name
            changed = True
        now = time.time()
        if "trial_ends_at" not in record:
            record["trial_ends_at"] = now + TRIAL_SECONDS
            changed = True
        if "balance" not in record:
            record["balance"] = 0.0
            changed = True
        if "last_charge_at" not in record:
            record["last_charge_at"] = None
            changed = True
        if "created_at" not in record:
            record["created_at"] = now
            changed = True
        if changed:
            save_data_locked()


def is_admin(user_id: int) -> bool:
    return config.admin_ids is not None and user_id in config.admin_ids


def access_status(user_id: int, record: dict[str, Any], now: float | None = None) -> str:
    if is_admin(user_id):
        return "admin"
    now = time.time() if now is None else now
    if now < float(record.get("trial_ends_at", 0)):
        return "trial"
    if float(record.get("balance", 0)) >= config.daily_price:
        return "paid"
    return "blocked"


def block_message(user_id: int, record: dict[str, Any]) -> str | None:
    if access_status(user_id, record) == "blocked":
        return BLOCK_MESSAGE
    return None


async def charge_daily(user_id: int) -> bool:
    """Kunlik to'lovni yechadi. False -> ish to'xtatilishi kerak."""
    if is_admin(user_id):
        return True
    now = time.time()
    async with _data_lock:
        record = get_user(user_id)
        if now < float(record.get("trial_ends_at", 0)):
            return True
        last = record.get("last_charge_at")
        if isinstance(last, (int, float)) and now - float(last) < DAILY_SECONDS:
            return True
        balance = float(record.get("balance", 0))
        if balance < config.daily_price:
            record["running"] = False
            record["blocked_reason"] = "balance"
            save_data_locked()
            return False
        record["balance"] = round(balance - config.daily_price, 2)
        record["last_charge_at"] = now
        record["blocked_reason"] = None
        save_data_locked()
        return True


def admin_user_view(user_id: int, record: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": user_id,
        "username": record.get("username") or "",
        "first_name": record.get("first_name") or "",
        "balance": round(float(record.get("balance", 0)), 2),
        "trial_ends_at": float(record.get("trial_ends_at", 0)),
        "running": bool(record.get("running", False)),
        "authenticated": bool(record.get("session")),
        "status": access_status(user_id, record),
        "created_at": float(record.get("created_at", 0)),
        "groups_count": len(record.get("groups_cache", [])),
        "enabled_count": sum(1 for value in record.get("enabled_groups", {}).values() if value),
    }


# ---------------------------------------------------------------------------
# Telethon mijozlari va kirish jarayoni
# ---------------------------------------------------------------------------


@dataclass
class PendingLogin:
    client: TelegramClient
    phone: str
    stage: str = "code"


class AuthRequired(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


_pending: dict[int, PendingLogin] = {}
_clients: dict[int, TelegramClient] = {}
_workers: dict[int, asyncio.Task[None]] = {}
_group_photos: dict[int, dict[str, str]] = {}


def normalize_phone(raw: str) -> str | None:
    cleaned = "".join(ch for ch in raw.strip() if ch in "0123456789+")
    if cleaned.count("+") > 1:
        return None
    digits = cleaned.lstrip("+")
    if not 7 <= len(digits) <= 15:
        return None
    return "+" + digits


def valid_interval(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


async def drop_pending(user_id: int) -> None:
    pending = _pending.pop(user_id, None)
    if pending is not None:
        try:
            await pending.client.disconnect()
        except Exception as exc:
            log_error("pending-disconnect", exc)


async def get_client(user_id: int) -> TelegramClient:
    client = _clients.get(user_id)
    if client is not None:
        return client

    token = read_user(user_id).get("session")
    if not token:
        raise AuthRequired("Telegram sessiyasi topilmadi. Iltimos, qayta kiring.")

    try:
        session_string = config.fernet.decrypt(token.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError, UnicodeError):
        raise AuthRequired("Sessiya shifri buzilgan. Iltimos, qayta kiring.") from None

    client = TelegramClient(StringSession(session_string), config.api_id, config.api_hash)
    try:
        await client.connect()
        if not await client.is_user_authorized():
            await client.disconnect()
            async with _data_lock:
                record = get_user(user_id)
                record.pop("session", None)
                record["running"] = False
                await stop_worker(user_id)
                save_data_locked()
            raise AuthRequired("Telegram sessiyasi eskirgan. Iltimos, qayta kiring.")
    except AuthRequired:
        raise
    except Exception as exc:
        log_error("telethon-connect", exc)
        try:
            await client.disconnect()
        except Exception:
            pass
        raise AuthRequired("Telegramga ulanib bo'lmadi. Keyinroq qayta urining.") from None

    _clients[user_id] = client
    return client


async def get_client_or_401(user_id: int) -> TelegramClient:
    try:
        return await get_client(user_id)
    except AuthRequired as exc:
        raise HTTPException(status_code=401, detail=exc.message) from None


# ---------------------------------------------------------------------------
# Fon ishchisi (worker)
# ---------------------------------------------------------------------------


async def stop_worker(user_id: int) -> None:
    task = _workers.pop(user_id, None)
    if task is not None:
        task.cancel()


def on_worker_done(user_id: int, task: asyncio.Task[None]) -> None:
    if _workers.get(user_id) is task:
        _workers.pop(user_id, None)
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        log_error("worker", exc)


async def ensure_worker(user_id: int) -> None:
    task = _workers.get(user_id)
    if task is not None and not task.done():
        return
    task = asyncio.create_task(worker(user_id), name=f"worker-{user_id}")
    task.add_done_callback(lambda finished: on_worker_done(user_id, finished))
    _workers[user_id] = task


async def send_with_retry(client: TelegramClient, chat_id: int, message: str) -> None:
    for _ in range(4):
        try:
            await client.send_message(chat_id, message)
            return
        except errors.FloodWaitError as exc:
            await asyncio.sleep(exc.seconds + 1)
        except Exception as exc:
            log_error("send-message", exc)
            return
    logger.error("send-message: FloodWaitError (4 marta qayta urinildi)")


async def worker(user_id: int) -> None:
    while True:
        async with _data_lock:
            record = read_user(user_id)
            running = bool(record.get("running"))
            interval = record.get("interval")

        if not running:
            return
        if not valid_interval(interval):
            await asyncio.sleep(60)
            continue

        await asyncio.sleep(interval * 60)

        # Har bir siklda sozlamalar qaytadan o'qiladi: o'zgarishlar darhol qo'llaniladi.
        async with _data_lock:
            record = read_user(user_id)
            if not record.get("running"):
                return
            message = str(record.get("message", "")).strip()
            enabled = [
                int(group_id)
                for group_id, is_on in record.get("enabled_groups", {}).items()
                if is_on and str(group_id).lstrip("-").isdigit()
            ]

        if not message or not enabled:
            continue

        if not await charge_daily(user_id):
            return

        try:
            client = await get_client(user_id)
        except AuthRequired as exc:
            log_error("worker-auth", exc)
            async with _data_lock:
                record = get_user(user_id)
                record["running"] = False
                record.pop("session", None)
                save_data_locked()
            return
        except Exception as exc:
            log_error("worker-client", exc)
            await asyncio.sleep(60)
            continue

        for index, chat_id in enumerate(enabled):
            if index:
                await asyncio.sleep(random.uniform(5.0, 10.0))
            await send_with_retry(client, chat_id, message)


# ---------------------------------------------------------------------------
# Bot: /start -> Mini App tugmasi
# ---------------------------------------------------------------------------

bot = Bot(
    token=config.bot_token,
    session=AiohttpSession(),
    default=DefaultBotProperties(parse_mode="HTML"),
)
dp = Dispatcher()


async def cmd_start(message: types.Message) -> None:
    admin = message.from_user is not None and is_admin(message.from_user.id)
    if admin:
        text = (
            "Assalomu alaykum, administrator! Foydalanuvchilar va to'lovlarni boshqarish "
            "uchun mini ilovani oching. Telefon raqam bilan kirish shart emas."
        )
        button_text = "Admin panelini ochish"
    else:
        text = "Assalomu alaykum! Guruhlarga xabar yuborishni boshqarish uchun mini ilovani oching."
        button_text = "Mini ilovani ochish"

    keyboard = types.InlineKeyboardMarkup(
        inline_keyboard=[
            [
                types.InlineKeyboardButton(
                    text=button_text,
                    web_app=types.WebAppInfo(url=config.webapp_url),
                )
            ]
        ]
    )
    await message.answer(text, reply_markup=keyboard)


dp.message.register(cmd_start, Command("start"))


async def run_polling() -> None:
    try:
        await dp.start_polling(bot)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        log_error("bot-polling", exc)


# ---------------------------------------------------------------------------
# FastAPI ilova va hayotiy tsikl
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _data
    _data = load_data()

    polling_task = asyncio.create_task(run_polling(), name="bot-polling")

    for user_id_raw, record in list(_data.get("users", {}).items()):
        if not isinstance(record, dict) or not record.get("running") or not record.get("session"):
            continue
        try:
            user_id = int(user_id_raw)
        except (ValueError, TypeError):
            continue
        await ensure_worker(user_id)

    yield

    tasks = list(_workers.values()) + [polling_task]
    for task in tasks:
        task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    for client in list(_clients.values()):
        try:
            await client.disconnect()
        except Exception as exc:
            log_error("client-disconnect", exc)
    _clients.clear()
    for user_id in list(_pending):
        await drop_pending(user_id)


app = FastAPI(
    title="Telegram Userbot Panel",
    docs_url=None,
    redoc_url=None,
    lifespan=lifespan,
)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content={"detail": "Kiritilgan ma'lumotlar noto'g'ri. Maydonlarni tekshirib, qayta urining."},
    )


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health", include_in_schema=False)
async def health() -> dict[str, bool]:
    return {"ok": True}


# ---------------------------------------------------------------------------
# API: so'rov modellari
# ---------------------------------------------------------------------------


class PhoneIn(BaseModel):
    phone: str


class SignInIn(BaseModel):
    phone: str
    code: str
    password: str | None = None


class SettingsIn(BaseModel):
    message: str
    interval: int


class ToggleIn(BaseModel):
    group_id: str
    enabled: bool


class TopUpIn(BaseModel):
    user_id: int
    amount: int


# ---------------------------------------------------------------------------
# API: kirish, chiqish va holat
# ---------------------------------------------------------------------------


@app.get("/api/state")
async def api_state(user_id: int = Depends(current_user)) -> dict[str, Any]:
    record = read_user(user_id)
    pending = _pending.get(user_id)
    if pending is not None:
        stage = pending.stage
    else:
        stage = "phone"
    has_session = bool(record.get("session"))
    return {
        "authenticated": is_admin(user_id) or has_session,
        "has_session": has_session,
        "stage": stage,
        "message": record.get("message", ""),
        "interval": record.get("interval", 10),
        "running": bool(record.get("running", False)),
        "groups_count": len(record.get("groups_cache", [])),
        "username": record.get("username") or "",
        "first_name": record.get("first_name") or "",
        "admin": is_admin(user_id),
        "balance": round(float(record.get("balance", 0)), 2),
        "trial_ends_at": float(record.get("trial_ends_at", 0)),
        "price": config.daily_price,
        "status": access_status(user_id, record),
        "blocked_message": block_message(user_id, record),
    }


@app.post("/api/send_code")
async def api_send_code(body: PhoneIn, user_id: int = Depends(current_user)) -> dict[str, Any]:
    if read_user(user_id).get("session"):
        raise HTTPException(status_code=400, detail="Siz allaqachon kiringansiz. Avval 'Chiqish' tugmasini bosing.")

    phone = normalize_phone(body.phone)
    if phone is None:
        raise HTTPException(
            status_code=400,
            detail="Raqam noto'g'ri. +998901234567 ko'rinishida, xalqaro formatda kiriting.",
        )

    await drop_pending(user_id)
    client = TelegramClient(StringSession(), config.api_id, config.api_hash)

    try:
        await client.connect()
        await client.send_code_request(phone)
    except errors.PhoneNumberInvalidError:
        await client.disconnect()
        raise HTTPException(
            status_code=400,
            detail="Raqam noto'g'ri yoki mavjud emas. +998901234567 ko'rinishida qayta kiriting.",
        ) from None
    except errors.ApiIdInvalidError:
        await client.disconnect()
        raise HTTPException(
            status_code=500,
            detail="API_ID yoki API_HASH noto'g'ri. Serverdagi .env sozlamalarini tekshiring.",
        ) from None
    except errors.FloodWaitError as exc:
        await client.disconnect()
        raise HTTPException(
            status_code=400,
            detail=f"Juda ko'p kod so'raldi. {exc.seconds} soniya kutib, qayta urining.",
        ) from None
    except Exception as exc:
        log_error("send-code", exc)
        await client.disconnect()
        raise HTTPException(
            status_code=500,
            detail="Kod yuborilmadi. Raqamni tekshirib, bir oz kutib qayta urining.",
        ) from None

    _pending[user_id] = PendingLogin(client=client, phone=phone)
    return {"ok": True, "stage": "code"}


@app.post("/api/sign_in")
async def api_sign_in(body: SignInIn, user_id: int = Depends(current_user)) -> dict[str, Any]:
    pending = _pending.get(user_id)
    if pending is None:
        raise HTTPException(status_code=400, detail="Avval telefon raqamingizga kod yuboring.")

    phone = normalize_phone(body.phone)
    if phone is None or phone != pending.phone:
        raise HTTPException(
            status_code=400,
            detail="Raqam mos kelmadi. Qaytadan telefon raqamini kiriting.",
        )

    code = body.code.strip()
    if not code or not code.isdigit():
        raise HTTPException(status_code=400, detail="Kod faqat raqamlardan iborat bo'lishi kerak.")

    password = body.password

    try:
        if pending.stage == "password":
            if not password:
                raise HTTPException(status_code=400, detail="Hisob 2FA paroli bilan himoyalangan. Parolni kiriting.")
            await pending.client.sign_in(password=password)
        else:
            await pending.client.sign_in(phone=phone, code=code)
    except errors.SessionPasswordNeededError:
        pending.stage = "password"
        return {"ok": False, "stage": "password", "detail": "Hisob 2FA paroli bilan himoyalangan. Parolni kiriting."}
    except errors.PhoneCodeInvalidError:
        raise HTTPException(
            status_code=400,
            detail="Tasdiqlash kodi noto'g'ri. Kodni qayta tekshirib kiriting yoki yangi kod so'rang.",
        ) from None
    except errors.PhoneCodeExpiredError:
        await drop_pending(user_id)
        raise HTTPException(
            status_code=400,
            detail="Tasdiqlash kodi eskirgan. 'Kodni qayta yuborish' tugmasini bosing.",
        ) from None
    except errors.PasswordHashInvalidError:
        raise HTTPException(
            status_code=400,
            detail="2FA paroli noto'g'ri. Parolni tekshirib, qayta kiriting.",
        ) from None
    except errors.FloodWaitError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Juda ko'p noto'g'ri urinish. {exc.seconds} soniya kutib qayta urining.",
        ) from None
    except HTTPException:
        raise
    except Exception as exc:
        log_error("sign-in", exc)
        raise HTTPException(status_code=500, detail="Kirish amalga oshmadi. Qaytadan urining.") from None

    session_string = pending.client.session.save()
    encrypted = config.fernet.encrypt(session_string.encode("utf-8")).decode("utf-8")

    _clients[user_id] = pending.client
    _pending.pop(user_id, None)
    async with _data_lock:
        record = get_user(user_id)
        record["session"] = encrypted
        save_data_locked()

    return {"ok": True, "stage": "done"}


@app.post("/api/logout")
async def api_logout(user_id: int = Depends(current_user)) -> dict[str, Any]:
    async with _data_lock:
        await stop_worker(user_id)
        _data.get("users", {}).pop(str(user_id), None)
        _group_photos.pop(user_id, None)
        save_data_locked()

    clients = [client for client in (_clients.pop(user_id, None),) if client is not None]
    pending = _pending.pop(user_id, None)
    if pending is not None:
        clients.append(pending.client)

    for client in clients:
        try:
            await client.log_out()
        except Exception as exc:
            log_error("logout", exc)
        finally:
            try:
                await client.disconnect()
            except Exception as exc:
                log_error("logout-disconnect", exc)

    return {"ok": True}


# ---------------------------------------------------------------------------
# API: sozlamalar, guruhlar va ishga tushirish
# ---------------------------------------------------------------------------


@app.post("/api/settings")
async def api_settings(body: SettingsIn, user_id: int = Depends(current_user)) -> dict[str, Any]:
    require_session(user_id)
    message = body.message.strip()
    if not message:
        raise HTTPException(status_code=400, detail="Xabar matnini kiriting.")
    if not valid_interval(body.interval):
        raise HTTPException(status_code=400, detail="Oraliq kamida 1 daqiqa bo'lishi kerak.")

    async with _data_lock:
        record = get_user(user_id)
        record["message"] = message
        record["interval"] = body.interval
        save_data_locked()

    return {"ok": True, "message": message, "interval": body.interval}


async def get_group_photo(client: TelegramClient, entity: Any) -> str | None:
    """Guruh rasmini kichik thumbnail sifatida data URI ga aylantiradi."""
    try:
        photos = await client.get_profile_photos(entity, limit=1)
        if not photos:
            return None
        buffer = BytesIO()
        await client.download_file(photos[0], file=buffer, thumb=0)
        raw = buffer.getvalue()
        if not raw:
            return None
        return "data:image/jpeg;base64," + base64.b64encode(raw).decode("ascii")
    except Exception as exc:
        log_error("group-photo", exc)
        return None


@app.get("/api/groups")
async def api_groups(user_id: int = Depends(current_user)) -> dict[str, Any]:
    client = await get_client_or_401(user_id)
    groups: list[dict[str, str]] = []
    entities: dict[str, Any] = {}

    async for dialog in client.iter_dialogs():
        entity = dialog.entity
        is_group = isinstance(entity, Chat) or (
            isinstance(entity, Channel) and bool(entity.megagroup) and not bool(entity.broadcast)
        )
        if is_group:
            group_id = str(entity.id)
            groups.append({"id": group_id, "title": dialog.name or "Nomsiz guruh"})
            entities[group_id] = entity

    photos: dict[str, str] = {}
    for group in groups[:MAX_PHOTO_GROUPS]:
        photo = await get_group_photo(client, entities[group["id"]])
        if photo:
            photos[group["id"]] = photo
    _group_photos[user_id] = photos

    async with _data_lock:
        record = get_user(user_id)
        record["groups_cache"] = groups
        valid_ids = {group["id"] for group in groups}
        record["enabled_groups"] = {
            key: value
            for key, value in record.get("enabled_groups", {}).items()
            if str(key) in valid_ids
        }
        save_data_locked()
        enabled = record["enabled_groups"]

    return {
        "groups": [
            {
                "id": group["id"],
                "title": group["title"],
                "enabled": bool(enabled.get(group["id"])),
                "photo": photos.get(group["id"]),
            }
            for group in groups
        ]
    }


@app.post("/api/toggle")
async def api_toggle(body: ToggleIn, user_id: int = Depends(current_user)) -> dict[str, Any]:
    await get_client_or_401(user_id)
    group_id = str(body.group_id)

    async with _data_lock:
        record = get_user(user_id)
        known_ids = {group["id"] for group in record.get("groups_cache", [])}
        if group_id not in known_ids:
            raise HTTPException(
                status_code=400,
                detail="Bu guruh ro'yxatda yo'q. 'Guruhlar' sahifasini yangilang.",
            )
        record.setdefault("enabled_groups", {})[group_id] = bool(body.enabled)
        save_data_locked()

    return {"ok": True, "group_id": group_id, "enabled": bool(body.enabled)}


@app.post("/api/start")
async def api_start(user_id: int = Depends(current_user)) -> dict[str, Any]:
    require_session(user_id)
    record = read_user(user_id)
    blocked = block_message(user_id, record)
    if blocked:
        raise HTTPException(status_code=403, detail=blocked)
    if not str(record.get("message", "")).strip():
        raise HTTPException(status_code=400, detail="Avval 'Xabar' sahifasida xabar matnini kiriting.")
    if not valid_interval(record.get("interval")):
        raise HTTPException(status_code=400, detail="Oraliq kamida 1 daqiqa bo'lishi kerak.")

    await get_client_or_401(user_id)

    async with _data_lock:
        record = get_user(user_id)
        record["running"] = True
        save_data_locked()

    await ensure_worker(user_id)
    return {"ok": True, "running": True}


@app.post("/api/stop")
async def api_stop(user_id: int = Depends(current_user)) -> dict[str, Any]:
    require_session(user_id)
    async with _data_lock:
        record = get_user(user_id)
        record["running"] = False
        save_data_locked()
    await stop_worker(user_id)
    return {"ok": True, "running": False}


# ---------------------------------------------------------------------------
# API: admin (faqat ADMIN_IDS dagi foydalanuvchilar)
# ---------------------------------------------------------------------------


def require_admin(user_id: int) -> None:
    if not is_admin(user_id):
        raise HTTPException(status_code=403, detail="Bu bo'lim faqat administrator uchun.")


@app.get("/api/admin/users")
async def api_admin_users(user_id: int = Depends(current_user)) -> dict[str, Any]:
    require_admin(user_id)
    return {
        "users": [
            admin_user_view(int(uid), record)
            for uid, record in _data.get("users", {}).items()
            if isinstance(record, dict)
        ],
        "price": config.daily_price,
    }


@app.post("/api/admin/topup")
async def api_admin_topup(body: TopUpIn, user_id: int = Depends(current_user)) -> dict[str, Any]:
    require_admin(user_id)
    if not 1 <= body.amount <= 1_000_000:
        raise HTTPException(status_code=400, detail="Miqdor 1 dan 1 000 000 so'mgacha bo'lishi kerak.")

    async with _data_lock:
        record = get_user(body.user_id)
        record["balance"] = round(float(record.get("balance", 0)) + body.amount, 2)
        record["blocked_reason"] = None
        save_data_locked()
        view = admin_user_view(body.user_id, record)

    return {"ok": True, "user": view}
