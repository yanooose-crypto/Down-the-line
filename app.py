"""다운더라인 — 외부 독립 웹앱(PWA) 백엔드 (Flask + SQLite).

피클 미니앱과 별도로 어디서든 단독 배포할 수 있는 패키지.
  * 정적 PWA 자산(static/index.html, manifest.json, sw.js, 로고·아이콘) 서빙
  * 회원가입/승인제, 이름(아이디) + 생년월일(=비밀번호) 로그인
  * PBKDF2-SHA256 해시 저장, 세션 토큰은 SQLite sessions 테이블
  * 3단계 권한: developer(앱 개발자) / staff(운영진) / player(선수, 가입 기본값 고정)
      - developer: 모든 권한 + 전체 아이디 전적 조회/경기 관리. 개발자 계정은 탈퇴·거절·권한 변경 불가(403)
      - staff: 회원 개인정보(이름·생년월일·성별) 조회, 선수·운영진 승인/거절/탈퇴/권한 변경(player↔staff) 가능.
        앱 개발자 계정 대상 조작은 403 차단. 전체 전적 조회(타인)는 불가
      - player: 본인 전적·경기 입력·랭킹만 가능 (승인 전 로그인 차단)
  * 최초 개발자 계정은 환경변수 ADMIN_ID / ADMIN_BIRTH / ADMIN_GENDER 로만 시드한다.
    (코드에 실제 생년월일을 하드코딩하지 않는다)

환경변수
  PORT             (기본 8000) 리스닝 포트
  DATA_DIR         (기본 ./data) SQLite DB 파일이 저장되는 영구 볼륨 경로
  ADMIN_ID         최초 개발자 이름(아이디), 기본값 "오늘"
  ADMIN_BIRTH      최초 개발자 생년월일 8자리 (필수, 배포 시 직접 주입)
  ADMIN_GENDER     최초 개발자 성별 ("남" 또는 "여", 선택)
  ADMIN_RECOVERY_KEY  복구키 초기값(선택). 비워두면 서버가 처음 실행될 때 DTL-XXXX-XXXX-XXXX
                   형식의 복구키를 자동 생성하며, 개발자 마이페이지에서 보기/재발급할 수 있다.
  ADMIN_DEVICE_RESET  "1" 이면 다음 개발자 로그인 때 새 기기로 자동 재바인딩(비상용, 사용 후 삭제)
  ALLOWED_ORIGINS  CORS 허용 출처(쉼표 구분). 비우면 동일 출처만 허용

개발자 계정은 최초 로그인한 기기(브라우저 localStorage 의 랜덤 device_key)에 묶인다.
다른 기기에서 아이디·생년월일이 맞아도 device_key 가 다르면 로그인은 HTTP 403
(device_verification_required)으로 막고, 복구키를 입력하면 새 기기로 이전된다.
"""
import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import sys
from datetime import date, datetime, timedelta, timezone
from fractions import Fraction

from flask import Flask, Response, g, jsonify, request, send_from_directory

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

app = Flask(__name__, static_folder=STATIC_DIR, static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024  # 요청 본문 최대 256KB
app.json.ensure_ascii = False

KST = timezone(timedelta(hours=9))
DB_NAME = "downtheline.db"
PBKDF2_ITERS = 150_000
SESSION_DAYS = 365  # 가입 후 로그아웃 전까지 로그인 유지(장기 세션, 1년)
APP_VERSION = "1.0.0"

USERNAME_RE = re.compile(r"^[가-힣A-Za-z0-9._-]{2,20}$")
DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  birth_date TEXT NOT NULL,
  birth_hash TEXT NOT NULL,
  birth_salt TEXT NOT NULL,
  gender TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'player',
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL,
  avatar TEXT,
  avatar_rev INTEGER NOT NULL DEFAULT 0,
  admin_device_hash TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS matches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_by INTEGER NOT NULL,
  played_on TEXT NOT NULL,
  match_type TEXT NOT NULL,
  partner_uid INTEGER,
  partner_name TEXT NOT NULL DEFAULT '',
  opp1_uid INTEGER,
  opp1_name TEXT NOT NULL DEFAULT '',
  opp2_uid INTEGER,
  opp2_name TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL,
  score TEXT NOT NULL DEFAULT '',
  court TEXT NOT NULL DEFAULT '',
  memo TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_matches_creator ON matches(created_by);
CREATE INDEX IF NOT EXISTS idx_matches_played ON matches(played_on);
-- 아이디 중복 방지: 앞뒤 공백 제거 + 대소문자 무시 비교
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_name_ci ON users(LOWER(TRIM(username)));
"""

DUPLICATE_NAME_MSG = "이미 사용 중인 아이디입니다. 다른 이름(아이디)을 입력해 주세요."


class ApiError(Exception):
    def __init__(self, error, code="error", status=400):
        super().__init__(error)
        self.error = error
        self.code = code
        self.status = status


@app.errorhandler(ApiError)
def handle_api_error(e):
    return jsonify(ok=False, error=e.error, code=e.code), e.status


@app.errorhandler(413)
def handle_too_large(_e):
    return jsonify(ok=False, error="요청 용량이 너무 커요.", code="payload_too_large"), 413


# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------

def data_dir():
    d = os.environ.get("DATA_DIR") or os.path.join(BASE_DIR, "data")
    os.makedirs(d, exist_ok=True)
    return d


def db_path():
    return os.path.join(data_dir(), DB_NAME)


def now_str():
    return datetime.now(KST).strftime("%Y-%m-%d %H:%M:%S")


def today_kst():
    return datetime.now(KST).date()


def hash_password(password, salt_hex=None):
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERS)
    return dk.hex(), salt.hex()


def verify_password(password, stored_hash, salt_hex):
    try:
        salt = bytes.fromhex(salt_hex)
    except (TypeError, ValueError):
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERS)
    return hmac.compare_digest(dk.hex(), stored_hash or "")


def _clean_env_birth(v):
    b = str(v or "").strip().replace("-", "").replace(".", "").replace("/", "").replace(" ", "")
    if not re.fullmatch(r"\d{8}", b):
        return None
    try:
        d = date(int(b[:4]), int(b[4:6]), int(b[6:8]))
    except ValueError:
        return None
    if d.year < 1900 or d > today_kst():
        return None
    return b


def seed_admin_account(conn):
    """개발자 계정이 없을 때만 환경변수 값으로 최초 개발자 계정을 만든다.

    ADMIN_BIRTH 가 없거나 형식이 틀리면 아무 것도 만들지 않고 경고만 남긴다.
    """
    row = conn.execute("SELECT id FROM users WHERE role = 'developer' LIMIT 1").fetchone()
    if row is not None:
        return
    raw_id = os.environ.get("ADMIN_ID")
    admin_id = " ".join((raw_id if raw_id is not None else "오늘").split())
    birth = _clean_env_birth(os.environ.get("ADMIN_BIRTH"))
    gender = (os.environ.get("ADMIN_GENDER") or "").strip()
    if gender not in ("남", "여"):
        gender = ""
    if not birth:
        print(
            "[down-the-line] 개발자 계정이 아직 없습니다. 배포 환경변수 ADMIN_BIRTH(생년월일 8자리)를 "
            "설정한 뒤 다시 시작해 주세요.",
            file=sys.stderr,
        )
        return
    if not USERNAME_RE.match(admin_id):
        print(
            "[down-the-line] ADMIN_ID 형식이 올바르지 않아 개발자 계정을 만들지 못했습니다 "
            "(한글·영문·숫자·._- 2~20자, 공백 없이).",
            file=sys.stderr,
        )
        return
    clash = conn.execute(
        "SELECT id, role FROM users WHERE username = ? COLLATE NOCASE", (admin_id,)
    ).fetchone()
    if clash is not None:
        print(
            "[down-the-line] ADMIN_ID 와 같은 이름의 회원이 이미 있어 개발자 계정을 시드하지 못했습니다. "
            "다른 ADMIN_ID 를 설정해 주세요.",
            file=sys.stderr,
        )
        return
    ph, salt = hash_password(birth)
    conn.execute(
        "INSERT INTO users (username, birth_date, birth_hash, birth_salt, gender, role, status, created_at)"
        " VALUES (?, ?, ?, ?, ?, 'developer', 'approved', ?)",
        (admin_id, birth, ph, salt, gender, now_str()),
    )
    conn.commit()
    print(f"[down-the-line] 최초 개발자 계정 '{admin_id}' 을(를) 생성했습니다.", file=sys.stderr)


def init_db(conn):
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(SCHEMA)
    conn.commit()
    # 이전 버전 DB 호환: admin_device_hash 컬럼 보장
    cols = {r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
    if "admin_device_hash" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN admin_device_hash TEXT")
        conn.commit()
    seed_admin_account(conn)
    ensure_recovery_key(conn)


def normalize_recovery_key(value):
    return "".join(ch for ch in str(value or "").upper() if ch.isalnum())


def generate_recovery_key():
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    groups = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)]
    return "DTL-" + "-".join(groups)


def ensure_recovery_key(conn):
    """개발자 기기 이전용 복구키를 DB(settings)에서 읽고, 없으면 초기화한다.

    환경변수 ADMIN_RECOVERY_KEY 가 있으면 그 값을 초기값으로 저장하고,
    없으면 안전한 랜덤 복구키(DTL-XXXX-XXXX-XXXX)를 자동 생성한다.
    """
    row = conn.execute("SELECT value FROM settings WHERE key = 'recovery_key'").fetchone()
    if row is not None and str(row["value"] or "").strip():
        return row["value"]
    env_key = (os.environ.get("ADMIN_RECOVERY_KEY") or "").strip()
    key = env_key if env_key else generate_recovery_key()
    conn.execute(
        "INSERT INTO settings (key, value, updated_at) VALUES ('recovery_key', ?, ?)"
        " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        (key, now_str()),
    )
    conn.commit()
    return key


def get_db():
    if "db" not in g:
        conn = sqlite3.connect(db_path(), timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        init_db(conn)
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------

def bearer_token():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return ""
    return auth[7:].strip()


def sha256_hex(value):
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def is_valid_device_key(value):
    """클라이언트가 만든 랜덤 device_key (32자 이상 256자 이하 문자열)."""
    return isinstance(value, str) and 32 <= len(value.strip()) <= 256


def request_device_key():
    v = request.headers.get("X-Device-Key", "")
    return v.strip() if isinstance(v, str) else ""


def device_reset_enabled():
    return os.environ.get("ADMIN_DEVICE_RESET", "").strip().lower() in ("1", "true", "yes", "on")


def current_user():
    token = bearer_token()
    if not token:
        return None
    conn = get_db()
    row = conn.execute(
        "SELECT u.*, s.expires_at AS sess_expires_at"
        " FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?",
        (token,),
    ).fetchone()
    if row is None:
        return None
    try:
        exp = datetime.strptime(row["sess_expires_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=KST)
    except (TypeError, ValueError):
        exp = None
    if exp is None or exp < datetime.now(KST):
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()
        return None
    if row["status"] != "approved":
        return None
    # 개발자 계정: 세션 검증 시에도 바인딩된 device_key 가 일치해야 허용
    if row["role"] == "developer":
        bound = row["admin_device_hash"] if "admin_device_hash" in row.keys() else None
        dk = request_device_key()
        if not bound or not is_valid_device_key(dk) or not hmac.compare_digest(bound, sha256_hex(dk)):
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
            return None
    return row


def require_member():
    user = current_user()
    if user is None:
        raise ApiError("로그인이 필요해요.", "auth_required", 401)
    if user["status"] != "approved":
        raise ApiError("승인된 회원만 사용할 수 있어요.", "not_approved", 403)
    return user


def is_developer(user):
    """앱 개발자: DB role == 'developer' 인 승인 계정만."""
    return bool(user is not None and user["role"] == "developer")


def require_developer():
    user = require_member()
    if not is_developer(user):
        raise ApiError("앱 개발자 권한이 필요해요.", "developer_required", 403)
    return user


def require_staff():
    """운영진 또는 앱 개발자만 접근 가능."""
    user = require_member()
    if not (is_developer(user) or user["role"] == "staff"):
        raise ApiError("운영진 권한이 필요해요.", "staff_required", 403)
    return user


def avatar_url_of(user_id, has_avatar, avatar_rev):
    if not has_avatar:
        return None
    return f"avatar/{user_id}?v={avatar_rev or 0}"


def public_user(row):
    has_avatar = bool(row["avatar"])
    keys = row.keys()
    return {
        "id": row["id"],
        "name": row["username"],
        "role": row["role"],
        "status": row["status"],
        "has_avatar": has_avatar,
        "avatar_url": avatar_url_of(
            row["id"], has_avatar, row["avatar_rev"] if "avatar_rev" in keys else 0
        ),
    }


def self_user(row):
    """로그인한 본인에게만 돌려주는 내 정보(내 정보 수정 폼 입력값·가입일 포함)."""
    u = public_user(row)
    u["birth_date"] = row["birth_date"]
    u["gender"] = row["gender"]
    u["created_at"] = str(row["created_at"] or "")[:10]
    return u


def create_session(conn, user_id):
    token = secrets.token_urlsafe(32)
    now = datetime.now(KST)
    conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now.strftime("%Y-%m-%d %H:%M:%S"),))
    conn.execute(
        "INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (
            token,
            user_id,
            now.strftime("%Y-%m-%d %H:%M:%S"),
            (now + timedelta(days=SESSION_DAYS)).strftime("%Y-%m-%d %H:%M:%S"),
        ),
    )
    conn.commit()
    return token


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def clean_username(v):
    if not isinstance(v, str):
        raise ApiError("이름(아이디)을 입력해 주세요.", "invalid_username")
    u = " ".join(v.split())
    if not USERNAME_RE.match(u):
        raise ApiError(
            "이름(아이디)은 한글·영문·숫자·._- 로 2~20자 입력해 주세요 (공백 없이).",
            "invalid_username",
        )
    return u


def clean_birth(v):
    if not isinstance(v, str):
        raise ApiError("생년월일 8자리를 입력해 주세요 (예: 19870212).", "invalid_birth")
    b = v.strip().replace("-", "").replace(".", "").replace("/", "").replace(" ", "")
    if not re.fullmatch(r"\d{8}", b):
        raise ApiError("생년월일 8자리를 정확히 입력해 주세요 (예: 19870212).", "invalid_birth")
    try:
        d = date(int(b[:4]), int(b[4:6]), int(b[6:8]))
    except ValueError:
        raise ApiError("생년월일 8자리를 정확히 입력해 주세요 (예: 19870212).", "invalid_birth")
    if d.year < 1900 or d > today_kst():
        raise ApiError("생년월일 8자리를 정확히 입력해 주세요 (예: 19870212).", "invalid_birth")
    return b


def text_field(v, max_len, label, required=False):
    if v is None:
        v = ""
    if not isinstance(v, str):
        raise ApiError(f"{label} 입력이 올바르지 않아요.", "invalid_input")
    s = CONTROL_RE.sub(" ", v)
    s = " ".join(s.split())
    if len(s) > max_len:
        raise ApiError(f"{label}은(는) {max_len}자까지 입력할 수 있어요.", "invalid_input")
    if required and not s:
        raise ApiError(f"{label}을(를) 입력해 주세요.", "invalid_input")
    return s


def validate_match_payload(data, creator_id, conn):
    if not isinstance(data, dict):
        raise ApiError("잘못된 요청이에요.", "invalid_input")

    played_on = str(data.get("played_on") or "").strip()
    m = DATE_RE.match(played_on)
    if not m:
        raise ApiError("경기 날짜를 선택해 주세요.", "invalid_date")
    try:
        d = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        raise ApiError("경기 날짜가 올바르지 않아요.", "invalid_date")
    if d.year < 1990 or d > today_kst() + timedelta(days=1):
        raise ApiError("경기 날짜를 확인해 주세요.", "invalid_date")

    mtype = data.get("match_type")
    if mtype not in ("singles", "doubles"):
        raise ApiError("단식/복식을 선택해 주세요.", "invalid_type")

    result = data.get("result")
    if result not in ("win", "loss"):
        raise ApiError("승/패 결과를 선택해 주세요.", "invalid_result")

    score = text_field(data.get("score"), 60, "스코어")
    court = text_field(data.get("court"), 40, "코트")
    memo = text_field(data.get("memo"), 300, "메모")

    opponents_raw = data.get("opponents")
    if not isinstance(opponents_raw, list):
        raise ApiError("상대 정보를 확인해 주세요.", "invalid_participants")
    partner_raw = data.get("partner")

    if mtype == "singles":
        if len(opponents_raw) != 1:
            raise ApiError("단식은 상대 1명을 선택해 주세요.", "invalid_participants")
        partner_raw = None
    else:
        if len(opponents_raw) != 2:
            raise ApiError("복식은 상대 2명을 선택해 주세요.", "invalid_participants")
        if not partner_raw:
            raise ApiError("복식은 내 파트너를 선택해 주세요.", "invalid_participants")

    creator = conn.execute("SELECT id, username FROM users WHERE id = ?", (creator_id,)).fetchone()
    seen_ids = set()
    seen_names = {creator["username"].casefold()}

    def parse_person(obj, label):
        if not isinstance(obj, dict):
            raise ApiError(f"{label}을(를) 선택해 주세요.", "invalid_participants")
        uid = obj.get("user_id")
        if uid not in (None, ""):
            try:
                uid = int(uid)
            except (TypeError, ValueError):
                raise ApiError(f"{label} 정보가 올바르지 않아요.", "invalid_participants")
            if uid == creator_id:
                raise ApiError("본인은 상대나 파트너로 넣을 수 없어요.", "invalid_participants")
            row = conn.execute(
                "SELECT id, username FROM users WHERE id = ? AND status = 'approved'", (uid,)
            ).fetchone()
            if row is None:
                raise ApiError(f"{label}으로 선택한 회원을 찾을 수 없어요.", "invalid_participants")
            if uid in seen_ids:
                raise ApiError("같은 사람을 두 번 선택할 수 없어요.", "invalid_participants")
            if row["username"].casefold() in seen_names:
                raise ApiError("같은 이름의 참가자가 두 번 들어갔어요.", "invalid_participants")
            seen_ids.add(uid)
            seen_names.add(row["username"].casefold())
            return uid, row["username"]

        name = text_field(obj.get("name"), 20, label, required=True)
        key = name.casefold()
        if key in seen_names:
            raise ApiError("같은 이름의 참가자가 두 번 들어갔어요.", "invalid_participants")
        seen_names.add(key)
        return None, name

    partner_uid, partner_name = None, ""
    opp1_uid = opp1_name = opp2_uid = opp2_name = None
    if mtype == "doubles":
        partner_uid, partner_name = parse_person(partner_raw, "파트너")
        opp1_uid, opp1_name = parse_person(opponents_raw[0], "상대 1")
        opp2_uid, opp2_name = parse_person(opponents_raw[1], "상대 2")
    else:
        opp1_uid, opp1_name = parse_person(opponents_raw[0], "상대")
        opp2_uid, opp2_name = None, ""

    return {
        "played_on": played_on,
        "match_type": mtype,
        "partner_uid": partner_uid,
        "partner_name": partner_name or "",
        "opp1_uid": opp1_uid,
        "opp1_name": opp1_name or "",
        "opp2_uid": opp2_uid,
        "opp2_name": opp2_name or "",
        "result": result,
        "score": score,
        "court": court,
        "memo": memo,
    }


# ---------------------------------------------------------------------------
# Stats computation
# ---------------------------------------------------------------------------

def person_of(uid, uname, stored_name):
    if uid is not None:
        return {
            "uid": uid,
            "name": uname or stored_name or "회원",
            "key": f"u:{uid}",
            "is_user": True,
        }
    name = (stored_name or "지인").strip() or "지인"
    return {"uid": None, "name": name, "key": "g:" + name.casefold(), "is_user": False}


def rate_of(wins, matches):
    if matches <= 0:
        return None
    return round(wins * 100.0 / matches, 1)


def exact_rate(entry):
    return Fraction(entry["wins"], entry["matches"]) if entry["matches"] else Fraction(0)


def build_highlight(entries, mode):
    if not entries:
        return None
    if mode == "most":
        best = max(e["matches"] for e in entries)
        cands = [e for e in entries if e["matches"] == best]
        cands.sort(key=lambda e: (-exact_rate(e), e["name"]))
    elif mode == "best":
        best_rate = max(exact_rate(e) for e in entries)
        c1 = [e for e in entries if exact_rate(e) == best_rate]
        best_matches = max(e["matches"] for e in c1)
        cands = [e for e in c1 if e["matches"] == best_matches]
        cands.sort(key=lambda e: e["name"])
    else:  # worst
        worst_rate = min(exact_rate(e) for e in entries)
        c1 = [e for e in entries if exact_rate(e) == worst_rate]
        best_matches = max(e["matches"] for e in c1)
        cands = [e for e in c1 if e["matches"] == best_matches]
        cands.sort(key=lambda e: e["name"])
    top = cands[0]
    return {
        "names": [e["name"] for e in cands],
        "keys": [e["key"] for e in cands],
        "matches": top["matches"],
        "wins": top["wins"],
        "losses": top["losses"],
        "win_rate": top["win_rate"],
        "last_played": top["last_played"],
    }


def compute_records(conn, target_id, type_filter, viewer_id=None, admin=False):
    target = conn.execute("SELECT id, username, status FROM users WHERE id = ?", (target_id,)).fetchone()
    if target is None:
        raise ApiError("회원을 찾을 수 없어요.", "not_found", 404)

    sql = """
      SELECT m.*,
             cu.username AS creator_username,
             pu.username AS partner_username,
             o1u.username AS opp1_username,
             o2u.username AS opp2_username
      FROM matches m
      LEFT JOIN users cu ON cu.id = m.created_by
      LEFT JOIN users pu ON pu.id = m.partner_uid
      LEFT JOIN users o1u ON o1u.id = m.opp1_uid
      LEFT JOIN users o2u ON o2u.id = m.opp2_uid
      WHERE (m.created_by = ? OR m.partner_uid = ? OR m.opp1_uid = ? OR m.opp2_uid = ?)
    """
    params = [target_id, target_id, target_id, target_id]
    if type_filter in ("singles", "doubles"):
        sql += " AND m.match_type = ?"
        params.append(type_filter)
    sql += " ORDER BY m.played_on DESC, m.id DESC"
    rows = conn.execute(sql, params).fetchall()

    wins = losses = 0
    opp_stats = {}
    partner_stats = {}
    match_items = []

    for r in rows:
        creator = person_of(r["created_by"], r["creator_username"], "")
        partner = None
        if r["match_type"] == "doubles":
            partner = person_of(r["partner_uid"], r["partner_username"], r["partner_name"])
            opps = [
                person_of(r["opp1_uid"], r["opp1_username"], r["opp1_name"]),
                person_of(r["opp2_uid"], r["opp2_username"], r["opp2_name"]),
            ]
        else:
            opps = [person_of(r["opp1_uid"], r["opp1_username"], r["opp1_name"])]

        if r["created_by"] == target_id:
            outcome = r["result"]
            my_partners = [partner] if partner else []
            opponents = opps
        elif partner is not None and partner["uid"] == target_id:
            outcome = r["result"]
            my_partners = [creator]
            opponents = opps
        elif any(o["uid"] == target_id for o in opps):
            outcome = "loss" if r["result"] == "win" else "win"
            my_partners = [o for o in opps if o["uid"] != target_id] if r["match_type"] == "doubles" else []
            opponents = [creator] + ([partner] if partner else [])
        else:
            continue

        is_win = outcome == "win"
        if is_win:
            wins += 1
        else:
            losses += 1

        for o in opponents:
            s = opp_stats.get(o["key"])
            if s is None:
                s = {
                    "key": o["key"],
                    "name": o["name"],
                    "is_user": o["is_user"],
                    "matches": 0,
                    "wins": 0,
                    "losses": 0,
                    "last_played": r["played_on"],
                }
                opp_stats[o["key"]] = s
            s["matches"] += 1
            if is_win:
                s["wins"] += 1
            else:
                s["losses"] += 1
            if r["played_on"] > s["last_played"]:
                s["last_played"] = r["played_on"]

        for p in my_partners:
            s = partner_stats.get(p["key"])
            if s is None:
                s = {
                    "key": p["key"],
                    "name": p["name"],
                    "is_user": p["is_user"],
                    "matches": 0,
                    "wins": 0,
                    "losses": 0,
                    "last_played": r["played_on"],
                }
                partner_stats[p["key"]] = s
            s["matches"] += 1
            if is_win:
                s["wins"] += 1
            else:
                s["losses"] += 1
            if r["played_on"] > s["last_played"]:
                s["last_played"] = r["played_on"]

        def ref(p):
            return None if p is None else {"uid": p["uid"], "name": p["name"]}

        match_items.append(
            {
                "id": r["id"],
                "played_on": r["played_on"],
                "match_type": r["match_type"],
                "result": outcome,
                "score": r["score"],
                "court": r["court"],
                "memo": r["memo"],
                "partners": [p["name"] for p in my_partners],
                "partner_ref": ref(my_partners[0]) if my_partners else None,
                "opponents": [o["name"] for o in opponents],
                "opponent_refs": [ref(o) for o in opponents],
                "created_by": r["created_by"],
                "created_by_name": creator["name"],
                "created_by_me": bool(viewer_id is not None and r["created_by"] == viewer_id),
                "editable": bool(
                    viewer_id is not None
                    and not admin
                    and r["created_by"] == viewer_id
                    and r["created_by"] == target_id
                ),
                "deletable": bool(admin),
            }
        )

    def finish(stats):
        out = []
        for s in stats.values():
            s["win_rate"] = rate_of(s["wins"], s["matches"])
            out.append(s)
        out.sort(key=lambda e: (-e["matches"], -exact_rate(e), -e["wins"], e["name"]))
        return out

    opponents = finish(opp_stats)
    partners = finish(partner_stats)
    total = wins + losses

    return {
        "user": {"id": target["id"], "name": target["username"], "status": target["status"]},
        "filter": type_filter,
        "summary": {
            "total": total,
            "wins": wins,
            "losses": losses,
            "win_rate": rate_of(wins, total),
        },
        "highlights": {
            "most_met": build_highlight(opponents, "most"),
            "best_rate": build_highlight(opponents, "best"),
            "worst_rate": build_highlight(opponents, "worst"),
        },
        "opponents": opponents,
        "partners": partners,
        "matches": match_items,
    }


def compute_ranking(conn, filter_type):
    """승인된 회원 전체의 랭킹 포인트를 계산한다.

    승리 = +3점, 패배 = +1점 (단식·복식 모두, 복식은 팀원 각각 적용).
    정렬: 포인트 높은 순 → 승수 많은 순 → 승률 높은 순 → 이름 가나다순.
    동률(포인트·승수 동일)은 표준 경쟁 순위(1, 1, 3)로 매긴다.
    """
    users = conn.execute(
        "SELECT id, username, avatar, avatar_rev FROM users WHERE status = 'approved'"
    ).fetchall()
    stats = {}
    for u in users:
        has_avatar = bool(u["avatar"])
        stats[u["id"]] = {
            "user_id": u["id"],
            "name": u["username"],
            "points": 0,
            "matches": 0,
            "wins": 0,
            "losses": 0,
            "has_avatar": has_avatar,
            "avatar_url": avatar_url_of(u["id"], has_avatar, u["avatar_rev"]),
        }

    sql = "SELECT created_by, match_type, partner_uid, opp1_uid, opp2_uid, result FROM matches"
    params = []
    if filter_type in ("singles", "doubles"):
        sql += " WHERE match_type = ?"
        params.append(filter_type)
    for r in conn.execute(sql, params):
        side_a = [r["created_by"]]
        side_b = [r["opp1_uid"]]
        if r["match_type"] == "doubles":
            side_a.append(r["partner_uid"])
            side_b.append(r["opp2_uid"])
        side_a = [uid for uid in side_a if uid is not None]
        side_b = [uid for uid in side_b if uid is not None]
        if r["result"] == "win":
            winners, losers = side_a, side_b
        else:
            winners, losers = side_b, side_a
        for uid in winners:
            s = stats.get(uid)
            if s is not None:
                s["points"] += 3
                s["matches"] += 1
                s["wins"] += 1
        for uid in losers:
            s = stats.get(uid)
            if s is not None:
                s["points"] += 1
                s["matches"] += 1
                s["losses"] += 1

    def frac(e):
        return Fraction(e["wins"], e["matches"]) if e["matches"] else Fraction(0)

    entries = list(stats.values())
    entries.sort(key=lambda e: (-e["points"], -e["wins"], -frac(e), e["name"]))
    ranked = []
    prev_key = None
    for i, e in enumerate(entries):
        entry = dict(e)
        entry["win_rate"] = rate_of(e["wins"], e["matches"])
        entry["rank"] = i + 1
        key = (e["points"], e["wins"])
        if prev_key is not None and key == prev_key and ranked:
            entry["rank"] = ranked[-1]["rank"]
        ranked.append(entry)
        prev_key = key
    return ranked


def ranking_entry_public(e, me_id):
    """랭킹 공개 항목: 순위·이름·포인트·경기수·승·패·승률 + 아바타 메타(개인정보 없음)."""
    return {
        "rank": e["rank"],
        "name": e["name"],
        "points": e["points"],
        "matches": e["matches"],
        "wins": e["wins"],
        "losses": e["losses"],
        "win_rate": e["win_rate"],
        "is_me": bool(me_id is not None and e["user_id"] == me_id),
        "has_avatar": bool(e.get("has_avatar")),
        "avatar_url": e.get("avatar_url"),
    }


# ---------------------------------------------------------------------------
# PWA 정적 파일 서빙
# ---------------------------------------------------------------------------

STATIC_ROOT_FILES = {
    "manifest.json": ("application/manifest+json", "no-cache"),
    "logo.jpg": ("image/jpeg", "public, max-age=86400"),
    "icon-192.png": ("image/png", "public, max-age=86400"),
    "icon-512.png": ("image/png", "public, max-age=86400"),
    "favicon.png": ("image/png", "public, max-age=86400"),
}


@app.get("/")
@app.get("/index.html")
def index():
    resp = send_from_directory(STATIC_DIR, "index.html", mimetype="text/html")
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.get("/sw.js")
def service_worker():
    resp = send_from_directory(STATIC_DIR, "sw.js", mimetype="application/javascript")
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    resp.headers["Service-Worker-Allowed"] = "/"
    return resp


def _make_root_file_view(filename, mime, cache):
    def view():
        resp = send_from_directory(STATIC_DIR, filename, mimetype=mime)
        resp.headers["Cache-Control"] = cache
        return resp
    return view


for _fn, (_mime, _cache) in STATIC_ROOT_FILES.items():
    app.add_url_rule(
        "/" + _fn,
        endpoint="static_root_" + re.sub(r"[^A-Za-z0-9]", "_", _fn),
        view_func=_make_root_file_view(_fn, _mime, _cache),
    )


@app.get("/apple-touch-icon.png")
@app.get("/apple-touch-icon-precomposed.png")
def apple_touch_icon():
    resp = send_from_directory(STATIC_DIR, "icon-192.png", mimetype="image/png")
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


# ---------------------------------------------------------------------------
# CORS + 보안 헤더
# ---------------------------------------------------------------------------

def allowed_origins():
    return [o.strip().rstrip("/") for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]


@app.after_request
def add_security_headers(resp):
    path = request.path or ""
    origin = request.headers.get("Origin")
    allowed = allowed_origins()
    if origin and ("*" in allowed or origin.rstrip("/") in allowed):
        if "*" in allowed:
            resp.headers["Access-Control-Allow-Origin"] = "*"
        else:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Vary"] = "Origin"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
        resp.headers["Access-Control-Max-Age"] = "600"

    connect_src = " ".join(["'self'"] + [o for o in allowed if o != "*"])
    csp = (
        "default-src 'self'; "
        "img-src 'self' data: blob:; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        f"connect-src {connect_src}; "
        "manifest-src 'self'; worker-src 'self'; "
        "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    )
    resp.headers.setdefault("Content-Security-Policy", csp)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    if request.is_secure or request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip() == "https":
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers.setdefault("Pragma", "no-cache")
    return resp


# ---------------------------------------------------------------------------
# Routes: health / auth
# ---------------------------------------------------------------------------

@app.get("/api/health")
def health():
    try:
        conn = get_db()
        conn.execute("SELECT 1").fetchone()
        db_ok = True
    except Exception:  # pragma: no cover - 진단용
        db_ok = False
    body = {
        "ok": True,
        "status": "healthy" if db_ok else "degraded",
        "service": "down-the-line-pwa",
        "version": APP_VERSION,
        "time": now_str(),
        "db": db_ok,
    }
    return jsonify(body), (200 if db_ok else 503)


@app.get("/api/load")
def load():
    conn = get_db()
    approved = conn.execute("SELECT COUNT(*) AS c FROM users WHERE status = 'approved'").fetchone()["c"]
    match_count = conn.execute("SELECT COUNT(*) AS c FROM matches").fetchone()["c"]
    return jsonify(ready=True, approved_count=approved, match_count=match_count)


@app.get("/api/me")
def me():
    user = current_user()
    if user is None:
        return jsonify(ok=True, authenticated=False)
    return jsonify(ok=True, authenticated=True, user=self_user(user))


@app.route("/api/me/profile", methods=["PATCH", "PUT", "POST"])
def update_me_profile():
    """본인 개인정보(이름·생년월일·성별) 수정 — developer / staff / player 모두 가능.

    - 이름(아이디) 중복 시 409
    - 생년월일이 바뀌면 비밀번호 해시(PBKDF2-SHA256)도 새 salt 로 함께 갱신
    - role·status 등 권한 필드는 요청에 있어도 무조건 무시한다.
    """
    user = require_member()
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        raise ApiError("잘못된 요청이에요.", "invalid_input")
    conn = get_db()

    new_name = user["username"]
    if "name" in data or "username" in data:
        raw_name = data.get("name") if "name" in data else data.get("username")
        new_name = clean_username(raw_name)

    new_birth = user["birth_date"]
    birth_changed = False
    if "birth_date" in data and data.get("birth_date") is not None:
        b = clean_birth(data.get("birth_date"))
        birth_changed = b != user["birth_date"]
        new_birth = b

    new_gender = user["gender"]
    if "gender" in data and data.get("gender") is not None:
        g = data.get("gender")
        if g not in ("남", "여"):
            raise ApiError("성별을 선택해 주세요.", "invalid_gender")
        new_gender = g

    clash = conn.execute(
        "SELECT id FROM users WHERE username = ? COLLATE NOCASE AND id <> ?",
        (new_name, user["id"]),
    ).fetchone()
    if clash is not None:
        raise ApiError(DUPLICATE_NAME_MSG, "username_taken", 409)

    try:
        if birth_changed:
            ph, salt = hash_password(new_birth)
            conn.execute(
                "UPDATE users SET birth_hash = ?, birth_salt = ? WHERE id = ?",
                (ph, salt, user["id"]),
            )
        conn.execute(
            "UPDATE users SET username = ?, birth_date = ?, gender = ? WHERE id = ?",
            (new_name, new_birth, new_gender, user["id"]),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        raise ApiError(DUPLICATE_NAME_MSG, "username_taken", 409)
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
    return jsonify(
        ok=True,
        user=self_user(row),
        message="내 정보를 수정했어요. 다음 로그인부터 바뀐 생년월일이 비밀번호로 쓰여요.",
    )


@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    username = clean_username(data.get("username"))
    birth = clean_birth(data.get("birth_date"))
    gender = data.get("gender")
    if gender not in ("남", "여"):
        raise ApiError("성별을 선택해 주세요.", "invalid_gender")
    # 가입 권한은 항상 선수(player) 고정 — 요청에 role 이 들어와도 무시한다.
    conn = get_db()
    exists = conn.execute(
        "SELECT id FROM users WHERE LOWER(TRIM(username)) = LOWER(TRIM(?))", (username,)
    ).fetchone()
    if exists is not None:
        raise ApiError(DUPLICATE_NAME_MSG, "username_taken", 409)

    ph, salt = hash_password(birth)
    try:
        conn.execute(
            "INSERT INTO users (username, birth_date, birth_hash, birth_salt, gender, role, status, created_at)"
            " VALUES (?, ?, ?, ?, ?, 'player', 'pending', ?)",
            (username, birth, ph, salt, gender, now_str()),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        raise ApiError(DUPLICATE_NAME_MSG, "username_taken", 409)

    return (
        jsonify(
            ok=True,
            status="pending",
            role="player",
            message="가입 신청이 접수됐어요. 승인 후 선수로 로그인할 수 있어요.",
        ),
        201,
    )


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    raw_name = data.get("username")
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise ApiError("이름(아이디)을 입력해 주세요.", "invalid_input")
    username = " ".join(raw_name.split())
    birth = str(data.get("birth_date") or "")
    birth = birth.strip().replace("-", "").replace(".", "").replace("/", "").replace(" ", "")

    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)
    ).fetchone()
    invalid = ApiError("이름(아이디) 또는 생년월일이 올바르지 않아요.", "invalid_credentials", 401)
    if row is None:
        raise invalid
    if not verify_password(birth, row["birth_hash"], row["birth_salt"]):
        raise invalid
    if row["status"] == "pending":
        raise ApiError("개발자 승인을 기다리고 있어요. 승인 후 로그인할 수 있어요.", "pending", 403)
    if row["status"] == "rejected":
        raise ApiError("가입이 거절된 아이디예요. 개발자에게 문의해 주세요.", "rejected", 403)
    if row["status"] != "approved":
        raise ApiError("아직 로그인할 수 없는 상태예요.", "not_approved", 403)

    # 개발자 계정: 전용 기기 바인딩(최초 1회 자동 등록, 이후 일치해야만 로그인)
    if row["role"] == "developer":
        dk = data.get("device_key") or request_device_key()
        dk = dk.strip() if isinstance(dk, str) else ""
        bound = row["admin_device_hash"]
        if device_reset_enabled():
            # 비상용: ADMIN_DEVICE_RESET=1 이면 다음 정상 로그인에서 새 기기로 자동 재바인딩
            if not is_valid_device_key(dk):
                raise ApiError("기기 키가 필요해요. 앱을 새로고침한 뒤 다시 로그인해 주세요.", "device_key_required", 400)
            conn.execute("UPDATE users SET admin_device_hash = ? WHERE id = ?", (sha256_hex(dk), row["id"]))
            conn.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE role = 'developer')")
            conn.commit()
        elif not bound:
            if not is_valid_device_key(dk):
                raise ApiError("앱 개발자 계정은 전용 기기 등록이 필요합니다. 앱 화면에서 다시 로그인해 주세요.", "device_key_required", 403)
            conn.execute("UPDATE users SET admin_device_hash = ? WHERE id = ?", (sha256_hex(dk), row["id"]))
            conn.commit()
        elif not is_valid_device_key(dk) or not hmac.compare_digest(bound, sha256_hex(dk)):
            # 등록된 기기와 다름: 일반 토큰을 발급하지 않고 복구키 입력(기기 이전)을 요구
            raise ApiError(
                "새 기기에서 개발자 계정으로 이전하려면 복구키를 입력해 주세요.",
                "device_verification_required",
                403,
            )

    token = create_session(conn, row["id"])
    return jsonify(ok=True, token=token, user=self_user(row))


@app.get("/api/admin/recovery-key")
def admin_get_recovery_key():
    """등록된 개발자 기기에서만 복구키 조회 가능(다른 기기·staff·player 는 403/401)."""
    require_developer()
    conn = get_db()
    key = ensure_recovery_key(conn)
    return jsonify(ok=True, recovery_key=key)


@app.post("/api/admin/recovery-key/rotate")
def admin_rotate_recovery_key():
    """복구키 재발급 — 등록된 개발자 기기에서만 가능. 이전 복구키는 즉시 무효."""
    require_developer()
    conn = get_db()
    key = generate_recovery_key()
    conn.execute(
        "INSERT INTO settings (key, value, updated_at) VALUES ('recovery_key', ?, ?)"
        " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        (key, now_str()),
    )
    conn.commit()
    return jsonify(ok=True, recovery_key=key, message="새 복구키를 발급했어요. 이전 복구키는 더 이상 쓸 수 없어요.")


@app.post("/api/admin/rebind-device")
def rebind_device():
    """개발자 기기 이전: 아이디 + 생년월일 + 복구키로 새 기기를 등록한다.

    모두 일치하면 기존 기기 바인딩과 기존 개발자 세션을 전부 폐기하고, 새 기기
    device_key 해시로 바인딩을 갱신한 뒤 새 세션 토큰을 발급한다.
    """
    data = request.get_json(silent=True) or {}
    conn = get_db()

    # 1) 복구키 검사 (DB settings 의 복구키, 환경변수 ADMIN_RECOVERY_KEY 는 초기값일 뿐)
    expected = normalize_recovery_key(ensure_recovery_key(conn))
    recovery = normalize_recovery_key(data.get("recovery_key"))
    if not recovery or not hmac.compare_digest(recovery, expected):
        raise ApiError("복구키가 올바르지 않아요.", "invalid_recovery_key", 403)

    # 2) 아이디·생년월일(비밀번호) 검사
    raw_name = data.get("name") if "name" in data else data.get("username")
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise ApiError("이름(아이디)을 입력해 주세요.", "invalid_input")
    username = " ".join(raw_name.split())
    birth = str(data.get("birth_date") or "")
    birth = birth.strip().replace("-", "").replace(".", "").replace("/", "").replace(" ", "")
    dk = data.get("device_key") or request_device_key()
    dk = dk.strip() if isinstance(dk, str) else ""
    if not is_valid_device_key(dk):
        raise ApiError("기기 키가 필요해요. 앱을 새로고침한 뒤 다시 시도해 주세요.", "device_key_required", 400)

    row = conn.execute(
        "SELECT * FROM users WHERE username = ? COLLATE NOCASE AND role = 'developer'", (username,)
    ).fetchone()
    invalid = ApiError("이름(아이디) 또는 생년월일이 올바르지 않아요.", "invalid_credentials", 401)
    if row is None:
        raise invalid
    if not verify_password(birth, row["birth_hash"], row["birth_salt"]):
        raise invalid
    if row["status"] != "approved":
        raise ApiError("아직 로그인할 수 없는 상태예요.", "not_approved", 403)

    conn.execute("UPDATE users SET admin_device_hash = ? WHERE id = ?", (sha256_hex(dk), row["id"]))
    # 기존 개발자 세션을 전부 폐기 (구 기기에서는 즉시 로그아웃)
    conn.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE role = 'developer')")
    conn.commit()
    token = create_session(conn, row["id"])
    return jsonify(
        ok=True,
        token=token,
        user=self_user(row),
        message="새 기기로 개발자 계정을 이전했어요. 이제 이 기기에서만 개발자 로그인이 가능해요.",
    )


@app.post("/api/logout")
def logout():
    token = bearer_token()
    if token:
        conn = get_db()
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()
    return jsonify(ok=True)


# ---------------------------------------------------------------------------
# Routes: 프로필 사진 (avatar)
# ---------------------------------------------------------------------------

AVATAR_MAX_BYTES = 80 * 1024        # 디코딩된 이미지 최대 80KB
AVATAR_MAX_DATAURL = 140_000        # 요청 body 제한 안에서 안전한 data URL 최대 길이
AVATAR_DATA_RE = re.compile(r"^data:(image/(?:jpeg|png|webp));base64,([A-Za-z0-9+/]+={0,2})$")


def avatar_magic_ok(mime, raw):
    if mime == "image/jpeg":
        return raw[:3] == b"\xff\xd8\xff"
    if mime == "image/png":
        return raw[:8] == b"\x89PNG\r\n\x1a\n"
    if mime == "image/webp":
        return raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"
    return False


@app.post("/api/me/avatar")
def update_avatar():
    """본인 프로필 사진 업로드/변경/삭제 (avatar: null 이면 기본 아바타로 초기화)."""
    user = require_member()
    data = request.get_json(silent=True) or {}
    if "avatar" not in data:
        raise ApiError("사진 데이터가 없어요.", "invalid_avatar", 400)
    av = data.get("avatar")
    conn = get_db()

    if av is None or av == "":
        conn.execute(
            "UPDATE users SET avatar = NULL, avatar_rev = avatar_rev + 1 WHERE id = ?", (user["id"],)
        )
        conn.commit()
        return jsonify(ok=True, has_avatar=False, avatar_url=None)

    if not isinstance(av, str):
        raise ApiError("사진 데이터가 올바르지 않아요.", "invalid_avatar", 400)
    if len(av) > AVATAR_MAX_DATAURL:
        raise ApiError("사진 용량이 너무 커요. 다시 줄여서 올려주세요.", "avatar_too_large", 413)
    m = AVATAR_DATA_RE.match(av)
    if not m:
        raise ApiError("JPEG·PNG·WebP 이미지(data URL)만 올릴 수 있어요.", "invalid_avatar", 400)
    mime, b64 = m.group(1), m.group(2)
    try:
        raw = base64.b64decode(b64, validate=True)
    except Exception:
        raise ApiError("이미지 데이터가 올바르지 않아요.", "invalid_avatar", 400)
    if len(raw) == 0:
        raise ApiError("빈 이미지는 올릴 수 없어요.", "invalid_avatar", 400)
    if len(raw) > AVATAR_MAX_BYTES:
        raise ApiError("사진 용량은 80KB 이하만 가능해요.", "avatar_too_large", 413)
    if not avatar_magic_ok(mime, raw):
        raise ApiError("이미지 파일 내용이 형식과 맞지 않아요.", "invalid_avatar", 400)

    conn.execute(
        "UPDATE users SET avatar = ?, avatar_rev = avatar_rev + 1 WHERE id = ?", (av, user["id"])
    )
    conn.commit()
    row = conn.execute("SELECT avatar, avatar_rev FROM users WHERE id = ?", (user["id"],)).fetchone()
    return jsonify(
        ok=True,
        has_avatar=bool(row["avatar"]),
        avatar_url=avatar_url_of(user["id"], bool(row["avatar"]), row["avatar_rev"]),
    )


@app.get("/api/avatar/<int:user_id>")
def get_avatar(user_id):
    """프로필 사진 이미지만 반환(승인된 로그인 회원 전용). 개인정보 미포함."""
    require_member()
    conn = get_db()
    row = conn.execute(
        "SELECT avatar, status FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if row is None or row["status"] != "approved" or not row["avatar"]:
        raise ApiError("프로필 사진이 없어요.", "not_found", 404)
    m = re.match(r"^data:(image/(?:jpeg|png|webp));base64,(.+)$", row["avatar"], re.S)
    if not m:
        raise ApiError("프로필 사진이 없어요.", "not_found", 404)
    try:
        raw = base64.b64decode(m.group(2))
    except Exception:
        raise ApiError("프로필 사진이 없어요.", "not_found", 404)
    resp = Response(raw, mimetype=m.group(1))
    resp.headers["Cache-Control"] = "private, max-age=300"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


# ---------------------------------------------------------------------------
# Routes: ranking / members / records / matches
# ---------------------------------------------------------------------------

@app.get("/api/ranking")
def ranking():
    """랭킹 포인트 순위. 로그인한 승인 회원만 조회 가능.

    순위·이름·포인트·경기수·승·패·승률만 반환하며 생년월일·성별 등은 포함하지 않는다.
    """
    user = require_member()
    f = request.args.get("type", "all")
    if f not in ("all", "singles", "doubles"):
        f = "all"
    ranked = compute_ranking(get_db(), f)
    public = [ranking_entry_public(e, user["id"]) for e in ranked]
    me_entry = next((x for x in public if x["is_me"]), None)
    resp = jsonify(ok=True, filter=f, top5=public[:5], ranking=public, me=me_entry, total=len(public))
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/api/members")
def members():
    require_member()
    rows = get_db().execute(
        "SELECT id, username FROM users WHERE status = 'approved' ORDER BY username COLLATE NOCASE"
    ).fetchall()
    return jsonify(ok=True, members=[{"id": r["id"], "name": r["username"]} for r in rows])


def norm_name_key(s):
    return " ".join(str(s or "").split()).casefold()


@app.get("/api/matches/guests")
def guest_names():
    """미가입 지인(직접 입력한 이름) 목록과 각 지인의 경기 수.

    developer/staff 는 전체 경기, player 는 본인이 참여한 경기만 집계한다.
    """
    user = require_member()
    conn = get_db()
    privileged = is_developer(user) or user["role"] == "staff"
    sql = "SELECT * FROM matches"
    params = []
    if not privileged:
        sql += " WHERE (created_by = ? OR partner_uid = ? OR opp1_uid = ? OR opp2_uid = ?)"
        params = [user["id"]] * 4
    rows = conn.execute(sql, params).fetchall()
    guests = {}
    for r in rows:
        slots = []
        if r["match_type"] == "doubles" and r["partner_uid"] is None and r["partner_name"]:
            slots.append(r["partner_name"])
        if r["opp1_uid"] is None and r["opp1_name"]:
            slots.append(r["opp1_name"])
        if r["match_type"] == "doubles" and r["opp2_uid"] is None and r["opp2_name"]:
            slots.append(r["opp2_name"])
        seen = set()
        for nm in slots:
            key = norm_name_key(nm)
            if not key or key in seen:
                continue
            seen.add(key)
            g = guests.get(key)
            if g is None:
                g = {"name": " ".join(nm.split()), "matches": 0, "last_played": r["played_on"]}
                guests[key] = g
            g["matches"] += 1
            if r["played_on"] > g["last_played"]:
                g["last_played"] = r["played_on"]
    out = sorted(guests.values(), key=lambda g: (-g["matches"], g["name"]))
    return jsonify(ok=True, guests=out, scope="all" if privileged else "mine", total=len(out))


@app.post("/api/matches/link-guest")
def link_guest():
    """미가입 지인 이름의 과거 경기를 가입 회원 한 명에게 한 번에 연결한다.

    - guest_name: 직접 입력한 지인 이름 (앞뒤 공백·대소문자 무시로 찾음)
    - target_user_id: 연결할 승인된 회원 id
    - player 는 본인이 참여한 경기만, developer/staff 는 전체 경기 연결 가능
    - 대상 회원이 이미 참여한 경기(또는 한 경기에 같은 지인이 두 자리)는 중복을 막기 위해 건너뛴다
    """
    user = require_member()
    data = request.get_json(silent=True) or {}
    guest_name = text_field(data.get("guest_name"), 20, "지인 이름", required=True)
    try:
        target_id = int(data.get("target_user_id"))
    except (TypeError, ValueError):
        raise ApiError("연결할 회원을 선택해 주세요.", "invalid_target", 400)
    if target_id == user["id"]:
        raise ApiError("본인 계정으로는 연결할 수 없어요.", "invalid_target", 400)

    conn = get_db()
    target = conn.execute(
        "SELECT id, username, status FROM users WHERE id = ?", (target_id,)
    ).fetchone()
    if target is None or target["status"] != "approved":
        raise ApiError("연결할 회원을 찾을 수 없어요. (승인된 회원만 연결 가능)", "invalid_target", 404)

    gkey = norm_name_key(guest_name)
    privileged = is_developer(user) or user["role"] == "staff"
    sql = "SELECT * FROM matches"
    params = []
    if not privileged:
        sql += " WHERE (created_by = ? OR partner_uid = ? OR opp1_uid = ? OR opp2_uid = ?)"
        params = [user["id"]] * 4
    rows = conn.execute(sql, params).fetchall()

    linked = 0
    skipped = 0
    for r in rows:
        guest_slots = []
        if r["match_type"] == "doubles" and r["partner_uid"] is None and norm_name_key(r["partner_name"]) == gkey:
            guest_slots.append("partner")
        if r["opp1_uid"] is None and norm_name_key(r["opp1_name"]) == gkey:
            guest_slots.append("opp1")
        if r["match_type"] == "doubles" and r["opp2_uid"] is None and norm_name_key(r["opp2_name"]) == gkey:
            guest_slots.append("opp2")
        if not guest_slots:
            continue
        participants = {r["created_by"], r["partner_uid"], r["opp1_uid"], r["opp2_uid"]}
        if target_id in participants or len(guest_slots) > 1:
            skipped += 1
            continue
        slot = guest_slots[0]
        conn.execute(
            f"UPDATE matches SET {slot}_uid = ?, {slot}_name = ?, updated_at = ? WHERE id = ?",
            (target_id, target["username"], now_str(), r["id"]),
        )
        linked += 1
    conn.commit()

    if linked == 0 and skipped == 0:
        message = "연결할 경기가 없어요."
    elif skipped and not linked:
        message = f"'{guest_name}' 의 경기 {skipped}개는 대상 회원이 이미 참여 중이거나 중복이라 건너뛰었어요."
    else:
        message = f"'{guest_name}' 의 경기 {linked}개를 {target['username']} 님에게 연결했어요." + (f" ({skipped}개는 중복이라 건너뜀)" if skipped else "")
    return jsonify(
        ok=True,
        guest_name=guest_name,
        target={"id": target["id"], "name": target["username"]},
        linked=linked,
        skipped=skipped,
        message=message,
    )


@app.get("/api/records")
def my_records():
    user = require_member()
    f = request.args.get("type", "all")
    if f not in ("all", "singles", "doubles"):
        f = "all"
    data = compute_records(get_db(), user["id"], f, viewer_id=user["id"], admin=False)
    data["ok"] = True
    return jsonify(data)


def ref_key_of(ref):
    if ref is None:
        return None
    if ref.get("uid") is not None:
        return f"u:{ref['uid']}"
    return "g:" + (ref.get("name") or "").strip().casefold()


@app.get("/api/records/target")
def target_records():
    """특정 상대/파트너와의 상세 전적(모든 경기, 스코어·코트·메모 포함).

    key: 상대별/파트너별 목록의 key ('u:<id>' 또는 'g:<지인이름>')
    role: 'opponent' 또는 'partner'
    user_id: 기준 회원 id (본인 또는 앱 개발자가 다른 회원 조회 시)
    """
    user = require_member()
    role = request.args.get("role", "opponent")
    if role not in ("opponent", "partner"):
        raise ApiError("잘못된 요청이에요.", "invalid_role", 400)
    key = request.args.get("key", "")
    if not key:
        raise ApiError("대상을 선택해 주세요.", "invalid_key", 400)
    target_id = user["id"]
    raw_uid = request.args.get("user_id")
    if raw_uid not in (None, ""):
        try:
            target_id = int(raw_uid)
        except (TypeError, ValueError):
            raise ApiError("잘못된 요청이에요.", "invalid_user", 400)
        if target_id != user["id"] and not is_developer(user):
            raise ApiError("앱 개발자 권한이 필요해요.", "developer_required", 403)

    conn = get_db()
    data = compute_records(conn, target_id, "all", viewer_id=user["id"], admin=False)
    picked = []
    name = None
    for m in data["matches"]:
        if role == "opponent":
            refs = m.get("opponent_refs") or []
            hits = [r for r in refs if ref_key_of(r) == key]
        else:
            refs = [m.get("partner_ref")] if m.get("partner_ref") else []
            hits = [r for r in refs if ref_key_of(r) == key]
        if hits:
            picked.append(m)
            if name is None:
                name = hits[0].get("name")

    return jsonify(
        ok=True,
        role=role,
        key=key,
        name=name or "",
        target={"id": data["user"]["id"], "name": data["user"]["name"]},
        matches=picked,
    )


@app.post("/api/matches")
def create_match():
    user = require_member()
    conn = get_db()
    clean = validate_match_payload(request.get_json(silent=True) or {}, user["id"], conn)
    now = now_str()
    cur = conn.execute(
        "INSERT INTO matches (created_by, played_on, match_type, partner_uid, partner_name,"
        " opp1_uid, opp1_name, opp2_uid, opp2_name, result, score, court, memo, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            user["id"],
            clean["played_on"],
            clean["match_type"],
            clean["partner_uid"],
            clean["partner_name"],
            clean["opp1_uid"],
            clean["opp1_name"],
            clean["opp2_uid"],
            clean["opp2_name"],
            clean["result"],
            clean["score"],
            clean["court"],
            clean["memo"],
            now,
            now,
        ),
    )
    conn.commit()
    return jsonify(ok=True, id=cur.lastrowid), 201


@app.put("/api/matches/<int:match_id>")
def update_match(match_id):
    user = require_member()
    conn = get_db()
    row = conn.execute("SELECT id, created_by FROM matches WHERE id = ?", (match_id,)).fetchone()
    if row is None:
        raise ApiError("경기를 찾을 수 없어요.", "not_found", 404)
    if row["created_by"] != user["id"] and not is_developer(user):
        raise ApiError("본인이 등록한 경기만 수정할 수 있어요.", "forbidden", 403)
    clean = validate_match_payload(request.get_json(silent=True) or {}, user["id"], conn)
    conn.execute(
        "UPDATE matches SET played_on = ?, match_type = ?, partner_uid = ?, partner_name = ?,"
        " opp1_uid = ?, opp1_name = ?, opp2_uid = ?, opp2_name = ?, result = ?, score = ?,"
        " court = ?, memo = ?, updated_at = ? WHERE id = ?",
        (
            clean["played_on"],
            clean["match_type"],
            clean["partner_uid"],
            clean["partner_name"],
            clean["opp1_uid"],
            clean["opp1_name"],
            clean["opp2_uid"],
            clean["opp2_name"],
            clean["result"],
            clean["score"],
            clean["court"],
            clean["memo"],
            now_str(),
            match_id,
        ),
    )
    conn.commit()
    return jsonify(ok=True)


@app.delete("/api/matches/<int:match_id>")
def delete_match(match_id):
    user = require_member()
    conn = get_db()
    row = conn.execute("SELECT id, created_by FROM matches WHERE id = ?", (match_id,)).fetchone()
    if row is None:
        raise ApiError("경기를 찾을 수 없어요.", "not_found", 404)
    if row["created_by"] != user["id"] and not is_developer(user):
        raise ApiError("본인이 등록한 경기만 삭제할 수 있어요.", "forbidden", 403)
    conn.execute("DELETE FROM matches WHERE id = ?", (match_id,))
    conn.commit()
    return jsonify(ok=True)


def delete_user_cascade(conn, user_id):
    """회원 탈퇴: 이 회원이 등록한 경기는 삭제, 다른 경기의 참가자 자리는 지인 이름으로 남김."""
    conn.execute("DELETE FROM matches WHERE created_by = ?", (user_id,))
    conn.execute("UPDATE matches SET partner_uid = NULL WHERE partner_uid = ?", (user_id,))
    conn.execute("UPDATE matches SET opp1_uid = NULL WHERE opp1_uid = ?", (user_id,))
    conn.execute("UPDATE matches SET opp2_uid = NULL WHERE opp2_uid = ?", (user_id,))
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))


# ---------------------------------------------------------------------------
# Routes: admin (앱 개발자 전용 — 개인정보·전체 전적·역할 관리)
# ---------------------------------------------------------------------------

@app.get("/api/admin/users")
def admin_users():
    require_developer()
    conn = get_db()
    rows = conn.execute(
        "SELECT id, username, birth_date, gender, role, status, created_at, avatar, avatar_rev"
        " FROM users"
        " ORDER BY CASE role WHEN 'developer' THEN 0 WHEN 'staff' THEN 1 ELSE 2 END, id ASC"
    ).fetchall()
    ranked = compute_ranking(conn, "all")
    rank_map = {e["user_id"]: e for e in ranked}
    users = []
    for r in rows:
        rk = rank_map.get(r["id"])
        has_avatar = bool(r["avatar"])
        users.append(
            {
                "id": r["id"],
                "name": r["username"],
                "birth_date": r["birth_date"],
                "gender": r["gender"],
                "role": r["role"],
                "status": r["status"],
                "created_at": r["created_at"],
                "points": rk["points"] if rk is not None else 0,
                "rank": rk["rank"] if rk is not None else None,
                "has_avatar": has_avatar,
                "avatar_url": avatar_url_of(r["id"], has_avatar, r["avatar_rev"]),
            }
        )
    return jsonify(ok=True, users=users)


@app.post("/api/admin/users/<int:user_id>/approve")
def admin_approve(user_id):
    require_developer()
    conn = get_db()
    row = conn.execute("SELECT id, username, role, status FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        raise ApiError("회원을 찾을 수 없어요.", "not_found", 404)
    conn.execute("UPDATE users SET status = 'approved' WHERE id = ?", (user_id,))
    conn.commit()
    return jsonify(ok=True, status="approved")


@app.post("/api/admin/users/<int:user_id>/reject")
def admin_reject(user_id):
    require_developer()
    conn = get_db()
    row = conn.execute("SELECT id, username, role, status FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        raise ApiError("회원을 찾을 수 없어요.", "not_found", 404)
    if row["role"] == "developer":
        raise ApiError("앱 개발자 계정은 거절할 수 없어요.", "forbidden", 403)
    conn.execute("UPDATE users SET status = 'rejected' WHERE id = ?", (user_id,))
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.commit()
    return jsonify(ok=True, status="rejected")


@app.post("/api/admin/users/<int:user_id>/reset-password")
def admin_reset_password(user_id):
    actor = require_developer()
    conn = get_db()
    row = conn.execute("SELECT id, username, birth_date FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        raise ApiError("회원을 찾을 수 없어요.", "not_found", 404)
    ph, salt = hash_password(row["birth_date"])
    conn.execute("UPDATE users SET birth_hash = ?, birth_salt = ? WHERE id = ?", (ph, salt, user_id))
    if user_id == actor["id"]:
        conn.execute("DELETE FROM sessions WHERE user_id = ? AND token <> ?", (user_id, bearer_token()))
    else:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.commit()
    return jsonify(ok=True, message="비밀번호를 생년월일로 초기화했어요.")


@app.post("/api/admin/users/<int:user_id>/role")
def admin_set_role(user_id):
    """운영진 지정/해제 (player ↔ staff). 오직 앱 개발자만 가능."""
    require_developer()
    data = request.get_json(silent=True) or {}
    new_role = data.get("role")
    if new_role not in ("staff", "player"):
        raise ApiError("역할은 운영진(staff) 또는 선수(player)로만 변경할 수 있어요.", "invalid_role", 400)
    conn = get_db()
    row = conn.execute("SELECT id, role, status FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        raise ApiError("회원을 찾을 수 없어요.", "not_found", 404)
    if row["role"] == "developer":
        raise ApiError("앱 개발자 계정의 역할은 변경할 수 없어요.", "forbidden", 403)
    if new_role == "staff" and row["status"] != "approved":
        raise ApiError("승인된 회원만 운영진으로 지정할 수 있어요.", "not_approved", 400)
    conn.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
    # 역할 변경은 즉시 반영되도록 기존 로그인 세션을 정리
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.commit()
    return jsonify(ok=True, role=new_role)


@app.delete("/api/admin/users/<int:user_id>")
def admin_delete_user(user_id):
    require_developer()
    conn = get_db()
    row = conn.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        raise ApiError("회원을 찾을 수 없어요.", "not_found", 404)
    if row["role"] == "developer":
        raise ApiError("앱 개발자 계정은 탈퇴시킬 수 없어요.", "forbidden", 403)
    delete_user_cascade(conn, user_id)
    conn.commit()
    return jsonify(ok=True)


@app.get("/api/admin/records")
def admin_records():
    owner = require_developer()
    raw_id = request.args.get("user_id", "")
    try:
        target_id = int(raw_id)
    except (TypeError, ValueError):
        raise ApiError("회원을 선택해 주세요.", "invalid_user")
    f = request.args.get("type", "all")
    if f not in ("all", "singles", "doubles"):
        f = "all"
    conn = get_db()
    data = compute_records(conn, target_id, f, viewer_id=owner["id"], admin=True)
    ranked = compute_ranking(conn, f)
    rk = next((e for e in ranked if e["user_id"] == target_id), None)
    data["ranking"] = (
        {
            "rank": rk["rank"],
            "points": rk["points"],
            "matches": rk["matches"],
            "wins": rk["wins"],
            "losses": rk["losses"],
            "win_rate": rk["win_rate"],
            "total": len(ranked),
        }
        if rk is not None
        else None
    )
    data["ok"] = True
    return jsonify(data)


@app.delete("/api/admin/matches/<int:match_id>")
def admin_delete_match(match_id):
    require_developer()
    conn = get_db()
    row = conn.execute("SELECT id FROM matches WHERE id = ?", (match_id,)).fetchone()
    if row is None:
        raise ApiError("경기를 찾을 수 없어요.", "not_found", 404)
    conn.execute("DELETE FROM matches WHERE id = ?", (match_id,))
    conn.commit()
    return jsonify(ok=True)


# ---------------------------------------------------------------------------
# Routes: staff (운영진 — 개인정보 열람 + 선수·운영진 승인/거절/탈퇴/권한 변경. 앱 개발자 계정은 403 차단)
# ---------------------------------------------------------------------------

def staff_manageable_target(conn, actor, user_id):
    """운영진이 조작할 수 있는 대상인지 검증: 선수·운영진만 허용. developer 는 403."""
    row = conn.execute(
        "SELECT id, username, role, status FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if row is None:
        raise ApiError("회원을 찾을 수 없어요.", "not_found", 404)
    if row["role"] == "developer":
        raise ApiError("앱 개발자 계정은 변경할 수 없어요.", "forbidden", 403)
    if row["role"] not in ("player", "staff"):
        raise ApiError("운영진은 선수와 운영진 계정만 관리할 수 있어요.", "forbidden", 403)
    return row


@app.get("/api/staff/users")
def staff_users():
    """운영진 관리 화면용 회원 목록: 이름·생년월일·성별·역할·승인 상태·경기수·포인트."""
    require_staff()
    conn = get_db()
    rows = conn.execute(
        "SELECT id, username, birth_date, gender, role, status, created_at, avatar, avatar_rev FROM users"
        " ORDER BY CASE role WHEN 'developer' THEN 0 WHEN 'staff' THEN 1 ELSE 2 END, id ASC"
    ).fetchall()
    ranked = compute_ranking(conn, "all")
    rk_map = {e["user_id"]: e for e in ranked}
    users = []
    for r in rows:
        rk = rk_map.get(r["id"])
        has_avatar = bool(r["avatar"])
        users.append(
            {
                "id": r["id"],
                "name": r["username"],
                "birth_date": r["birth_date"],
                "gender": r["gender"],
                "role": r["role"],
                "status": r["status"],
                "created_at": r["created_at"],
                "matches": rk["matches"] if rk is not None else 0,
                "points": rk["points"] if rk is not None else 0,
                "rank": rk["rank"] if rk is not None else None,
                "has_avatar": has_avatar,
                "avatar_url": avatar_url_of(r["id"], has_avatar, r["avatar_rev"]),
            }
        )
    return jsonify(ok=True, users=users)


@app.post("/api/staff/users/<int:user_id>/approve")
def staff_approve(user_id):
    actor = require_staff()
    conn = get_db()
    staff_manageable_target(conn, actor, user_id)
    conn.execute("UPDATE users SET status = 'approved' WHERE id = ?", (user_id,))
    conn.commit()
    return jsonify(ok=True, status="approved")


@app.post("/api/staff/users/<int:user_id>/reject")
def staff_reject(user_id):
    actor = require_staff()
    conn = get_db()
    staff_manageable_target(conn, actor, user_id)
    conn.execute("UPDATE users SET status = 'rejected' WHERE id = ?", (user_id,))
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.commit()
    return jsonify(ok=True, status="rejected")


@app.post("/api/staff/users/<int:user_id>/role")
def staff_set_role(user_id):
    """운영진의 운영진 지정/해제 (player ↔ staff). 앱 개발자 계정은 403 차단."""
    actor = require_staff()
    data = request.get_json(silent=True) or {}
    new_role = data.get("role")
    if new_role not in ("staff", "player"):
        raise ApiError("역할은 운영진(staff) 또는 선수(player)로만 변경할 수 있어요.", "invalid_role", 400)
    conn = get_db()
    row = staff_manageable_target(conn, actor, user_id)
    if new_role == "staff" and row["status"] != "approved":
        raise ApiError("승인된 회원만 운영진으로 지정할 수 있어요.", "not_approved", 400)
    conn.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
    # 역할 변경은 즉시 반영되도록 대상의 기존 로그인 세션을 정리(본인이면 현재 세션은 유지)
    if user_id == actor["id"]:
        conn.execute("DELETE FROM sessions WHERE user_id = ? AND token <> ?", (user_id, bearer_token()))
    else:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.commit()
    return jsonify(ok=True, role=new_role)


@app.delete("/api/staff/users/<int:user_id>")
def staff_delete_user(user_id):
    actor = require_staff()
    conn = get_db()
    staff_manageable_target(conn, actor, user_id)
    delete_user_cascade(conn, user_id)
    conn.commit()
    return jsonify(ok=True)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=port, debug=False)
