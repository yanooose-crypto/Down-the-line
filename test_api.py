#!/usr/bin/env python3
"""다운더라인 PWA — API · PWA 자산 종합 자동 테스트.

실행:
    python3 tests/test_api.py

임시 폴더에 테스트용 SQLite DB 를 만들어 검사하고, 끝나면 임시 폴더를 통째로 삭제한다.
(패키지 폴더에는 어떤 DB/캐시 파일도 남기지 않는다.)
"""
import base64
import json
import os
import re
import shutil
import sqlite3
import struct
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.dirname(HERE)
sys.path.insert(0, PKG)

TMP = tempfile.mkdtemp(prefix="dtl_test_")
TEST_ADMIN_ID = "오늘"
TEST_ADMIN_BIRTH = "19900101"
TEST_ADMIN_GENDER = "남"
ENV_RECOVERY_KEY = "ENV-INIT-KEY-0000"
DEV_A = "device-key-A-" + "0" * 52   # 기기 A (최초 등록 기기)
DEV_B = "device-key-B-" + "1" * 52   # 기기 B (새 기기)
DEV_C = "device-key-C-" + "2" * 52   # 기기 C (비상 재설정용)
DEFAULT_DEVICE = {"key": DEV_A}

os.environ["DATA_DIR"] = TMP
os.environ["ADMIN_ID"] = TEST_ADMIN_ID
os.environ["ADMIN_BIRTH"] = TEST_ADMIN_BIRTH
os.environ["ADMIN_GENDER"] = TEST_ADMIN_GENDER
os.environ["ADMIN_RECOVERY_KEY"] = ENV_RECOVERY_KEY
os.environ["ALLOWED_ORIGINS"] = "https://app.example.com"

import app as dtl  # noqa: E402

client = dtl.app.test_client()

PASS = []
FAIL = []


def check(name, cond, detail=""):
    if cond:
        PASS.append(name)
        print(f"  [PASS] {name}")
    else:
        FAIL.append((name, detail))
        print(f"  [FAIL] {name} :: {detail}")


def req(method, path, body=None, token=None, headers=None):
    h = {"X-Device-Key": DEFAULT_DEVICE["key"]}
    if headers:
        h.update(headers)
    if token:
        h["Authorization"] = "Bearer " + token
    kw = {"headers": h}
    if body is not None:
        kw["json"] = body
    r = client.open(path, method=method, **kw)
    try:
        data = r.get_json()
    except Exception:
        data = None
    return r, data


def register(name, birth, gender="남", extra=None):
    body = {"username": name, "birth_date": birth, "gender": gender}
    if extra:
        body.update(extra)
    return req("POST", "/api/register", body)


def login(name, birth, device=None):
    dk = DEFAULT_DEVICE["key"] if device is None else device
    return req("POST", "/api/login",
               {"username": name, "birth_date": birth, "device_key": dk},
               headers={"X-Device-Key": dk})


def png_dims(raw):
    if raw[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    w, h = struct.unpack(">II", raw[16:24])
    return w, h


def jpeg_ok(raw):
    return raw[:3] == b"\xff\xd8\xff" and raw[-2:] == b"\xff\xd9"


def small_jpeg_data_url():
    """PIL 없이도 동작하는 아주 작은 유효 JPEG(1x1)."""
    # 1x1 JPEG (base64) — 표준 최소 JPEG
    b64 = (
        "/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////"
        "////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAA"
        "AAAAAAAAAAAAAP/aAAgBAQABPxA="
    )
    try:
        raw = base64.b64decode(b64)
        if raw[:3] == b"\xff\xd8\xff":
            return "data:image/jpeg;base64," + b64
    except Exception:
        pass
    return None


def big_jpeg_data_url(over_bytes=80 * 1024):
    raw = b"\xff\xd8\xff\xe0" + b"\x00" * (over_bytes + 10) + b"\xff\xd9"
    return "data:image/jpeg;base64," + base64.b64encode(raw).decode()


def main():
    print(f"임시 DATA_DIR: {TMP}")

    # =====================================================================
    print("\n== 1. PWA 정적 파일 · manifest · sw · 로고/아이콘 ==")
    r, _ = req("GET", "/api/health")
    check("GET /api/health → 200 healthy", r.status_code == 200 and r.get_json().get("status") == "healthy",
          f"{r.status_code} {r.get_data(as_text=True)[:120]}")
    check("health 응답 Cache-Control: no-store", r.headers.get("Cache-Control") == "no-store", r.headers.get("Cache-Control"))
    check("보안 헤더(CSP/X-Content-Type-Options/X-Frame-Options/Referrer-Policy)",
          all(k in r.headers for k in ("Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy")),
          str(dict(r.headers)))

    r = client.get("/")
    html = r.get_data(as_text=True)
    check("GET / → 200 text/html", r.status_code == 200 and "text/html" in r.headers.get("Content-Type", ""))
    check("HTML title = 다운더라인", "<title>다운더라인</title>" in html)
    check("HTML <img src=\"/logo.jpg\"> (헤더 + 로그인 히어로 2곳)",
          html.count('<img src="/logo.jpg"') == 2, f"count={html.count('<img src=\"/logo.jpg\"')}")
    check('HTML <link rel="manifest" href="/manifest.json">', '<link rel="manifest" href="/manifest.json">' in html)
    check('HTML <link rel="apple-touch-icon" href="/icon-192.png">', '<link rel="apple-touch-icon" href="/icon-192.png">' in html)
    check('HTML <link rel="icon" type="image/png" href="/icon-192.png">', '<link rel="icon" type="image/png" href="/icon-192.png">' in html)
    check('HTML theme-color #111214', '<meta name="theme-color" content="#111214">' in html)
    check('HTML apple-mobile-web-app-capable', 'name="apple-mobile-web-app-capable" content="yes"' in html)
    check("HTML 서비스 워커 등록 코드(/sw.js)", "navigator.serviceWorker.register('/sw.js'" in html)
    check("HTML 로그인 토큰 localStorage 저장(로그인 유지)", "localStorage.getItem(TOKEN_KEY)" in html and "localStorage.setItem(TOKEN_KEY" in html and "sessionStorage" not in html)
    check("HTML 헤더에 마이페이지 버튼이 로그아웃 바로 옆", bool(re.search(r'id="mypage-btn"[^>]*>마이페이지</button>\s*<button[^>]*id="logout-btn"', html)))
    check("HTML '내 정보 수정' 진입 버튼 · 마이페이지 폼(생년월일/성별/가입일 안내)", "내 정보 수정" in html and "가입일 " in html and "개인정보 수정" in html and "다음 로그인부터 바뀐 생년월일이 비밀번호" in html)
    check("HTML Pickle 전용 문구/개발자 모드 잔재 없음", "Pickle" not in html and "owner-card" not in html and "owner-open-btn" not in html)
    no_svg_ns = html.replace("http://www.w3.org/2000/svg", "")
    check("HTML 외부 CDN/폰트 의존 없음(로고·아이콘은 /logo.jpg 등 자체 서빙)", "http://" not in no_svg_ns and "https://" not in no_svg_ns, "external url found")

    r = client.get("/manifest.json")
    mf = r.get_json()
    check("GET /manifest.json → 200 + application/manifest+json",
          r.status_code == 200 and "manifest" in r.headers.get("Content-Type", ""), f"{r.status_code} {r.headers.get('Content-Type')}")
    check("manifest name/short_name = 다운더라인", mf.get("name") == "다운더라인" and mf.get("short_name") == "다운더라인")
    check("manifest display=standalone, start_url=/, theme/background=#111214",
          mf.get("display") == "standalone" and mf.get("start_url") == "/" and mf.get("theme_color") == "#111214" and mf.get("background_color") == "#111214")
    icons = mf.get("icons", [])
    icon_srcs = {(i.get("src"), i.get("sizes"), i.get("purpose")) for i in icons}
    check("manifest icons: /icon-192.png any · /icon-512.png any · /icon-512.png maskable",
          ("/icon-192.png", "192x192", "any") in icon_srcs and ("/icon-512.png", "512x512", "any") in icon_srcs and ("/icon-512.png", "512x512", "maskable") in icon_srcs,
          str(icon_srcs))
    check("manifest 모든 아이콘 파일 실제 존재(200)", all(client.get(i["src"]).status_code == 200 for i in icons))

    r = client.get("/sw.js")
    sw = r.get_data(as_text=True)
    check("GET /sw.js → 200 javascript", r.status_code == 200 and "javascript" in r.headers.get("Content-Type", ""), r.headers.get("Content-Type"))
    check("sw.js Cache-Control no-store + Service-Worker-Allowed: /",
          "no-store" in r.headers.get("Cache-Control", "") and r.headers.get("Service-Worker-Allowed") == "/")
    check("sw.js 오프라인 정적 캐시(cache.addAll, /index.html, /logo.jpg, 아이콘)",
          "cache.addAll" in sw and "/index.html" in sw and "/logo.jpg" in sw and "/icon-192.png" in sw and "/icon-512.png" in sw)
    check("sw.js /api/* 네트워크 우선 + no-store + 오프라인 JSON 오류", "startsWith('/api/')" in sw and "cache: 'no-store'" in sw and "code: 'offline'" in sw)

    r = client.get("/logo.jpg")
    logo = r.get_data()
    check("GET /logo.jpg → 200 image/jpeg, 유효 JPEG", r.status_code == 200 and r.headers.get("Content-Type") == "image/jpeg" and jpeg_ok(logo))
    r = client.get("/icon-192.png")
    i192 = r.get_data()
    check("GET /icon-192.png → 200 image/png, 192x192", r.status_code == 200 and r.headers.get("Content-Type") == "image/png" and png_dims(i192) == (192, 192), str(png_dims(i192)))
    r = client.get("/icon-512.png")
    i512 = r.get_data()
    check("GET /icon-512.png → 200 image/png, 512x512", r.status_code == 200 and r.headers.get("Content-Type") == "image/png" and png_dims(i512) == (512, 512), str(png_dims(i512)))
    r = client.get("/apple-touch-icon.png")
    check("GET /apple-touch-icon.png → 200 PNG(아이폰 홈 화면 아이콘)", r.status_code == 200 and r.headers.get("Content-Type") == "image/png" and png_dims(r.get_data()) == (192, 192))
    r = client.get("/favicon.png")
    check("GET /favicon.png → 200 PNG", r.status_code == 200 and r.headers.get("Content-Type") == "image/png")
    check("로고/아이콘 파일 크기 현실적(빈 파일/과대 파일 아님)", len(logo) > 5000 and 3000 < len(i192) < 200000 and 30000 < len(i512) < 400000,
          f"logo={len(logo)} i192={len(i192)} i512={len(i512)}")

    # CORS
    r = client.get("/api/health", headers={"Origin": "https://app.example.com"})
    check("CORS 허용 출처 → Access-Control-Allow-Origin 반환", r.headers.get("Access-Control-Allow-Origin") == "https://app.example.com")
    r = client.options("/api/login", headers={"Origin": "https://app.example.com", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type, authorization"})
    check("CORS preflight OPTIONS /api/login → 200 + 허용 헤더",
          r.status_code in (200, 204) and r.headers.get("Access-Control-Allow-Origin") == "https://app.example.com" and "Authorization" in r.headers.get("Access-Control-Allow-Headers", ""),
          f"{r.status_code} {dict(r.headers)}")
    r = client.get("/api/health", headers={"Origin": "https://evil.example.com"})
    check("CORS 비허용 출처 → ACAO 없음", r.headers.get("Access-Control-Allow-Origin") is None)

    # =====================================================================
    print("\n== 2. 최초 개발자 시드(환경변수) · 로그인 · 기기 바인딩 ==")
    r, d = login(TEST_ADMIN_ID, TEST_ADMIN_BIRTH)
    check("환경변수로 시드된 개발자 로그인 성공(최초 로그인 시 기기 자동 바인딩)", r.status_code == 200 and d.get("user", {}).get("role") == "developer", f"{r.status_code} {d}")
    dev_token = d["token"]
    dev_id = d["user"]["id"]
    conn = sqlite3.connect(dtl.db_path())
    bound = conn.execute("SELECT admin_device_hash FROM users WHERE id = ?", (dev_id,)).fetchone()[0]
    conn.close()
    check("최초 로그인 기기의 device_key 해시(SHA-256)가 계정에 영구 바인딩됨",
          bound == dtl.sha256_hex(DEV_A), str(bound)[:24] + "…")
    r, d = login(TEST_ADMIN_ID, TEST_ADMIN_BIRTH, device=DEV_B)
    check("★ 다른 기기(DEV_B)에서 같은 아이디·생년월일 로그인 → 403 device_verification_required (토큰 미발급)",
          r.status_code == 403 and d.get("code") == "device_verification_required" and "token" not in d, f"{r.status_code} {d}")
    check("새 기기 이전 안내 문구", d.get("error") == "새 기기에서 개발자 계정으로 이전하려면 복구키를 입력해 주세요.", str(d.get("error")))
    r, d = login(TEST_ADMIN_ID, TEST_ADMIN_BIRTH, device="")
    check("★ device_key 누락 로그인 → 403 차단", r.status_code == 403 and d.get("code") == "device_verification_required", f"{r.status_code} {d}")
    r, d = login(TEST_ADMIN_ID, TEST_ADMIN_BIRTH)
    check("등록된 기기(DEV_A)로 다시 로그인 → 200", r.status_code == 200 and d["user"]["role"] == "developer")
    check("개발자 응답에 가입일(created_at YYYY-MM-DD) 포함", bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", d.get("user", {}).get("created_at", ""))), str(d.get("user")))
    check("본인 응답에 생년월일·성별 포함(내 정보 수정용)", d["user"].get("birth_date") == TEST_ADMIN_BIRTH and d["user"].get("gender") == TEST_ADMIN_GENDER)

    r, d = login(TEST_ADMIN_ID, "00000000")
    check("개발자 잘못된 생년월일 → 401", r.status_code == 401)

    r, d = req("GET", "/api/me", token=dev_token)
    check("GET /api/me(토큰) → 로그인 유지 + created_at", r.status_code == 200 and d.get("authenticated") and d["user"].get("role") == "developer" and d["user"].get("created_at"))
    check("/api/me 응답 Cache-Control no-store", r.headers.get("Cache-Control") == "no-store")
    r, d = req("GET", "/api/me")
    check("토큰 없이 GET /api/me → authenticated=false", d.get("authenticated") is False)

    # 세션 만료 1년(로그인 유지)
    conn = sqlite3.connect(dtl.db_path())
    row = conn.execute("SELECT created_at, expires_at FROM sessions WHERE token = ?", (dev_token,)).fetchone()
    conn.close()
    check("세션 토큰 1년 유효(로그아웃 전까지 로그인 유지)", bool(row) and row[1][:4] == str(int(row[0][:4]) + (1 if row[0][5:10] >= row[1][5:10] else 0)),
          str(row))

    # =====================================================================
    print("\n== 3. 가입 · role 위조 방지 · 승인 전 차단 ==")
    players = [
        ("철수", "19910101", "남"),
        ("영희", "19920202", "여"),
        ("민수", "19930303", "남"),
        ("지수", "19940404", "여"),
        ("현우", "19950505", "남"),
        ("서연", "19960606", "여"),
        ("도윤", "19970707", "남"),
    ]
    r, d = register("철수", "19910101", "남", extra={"role": "developer", "status": "approved"})
    check("가입 성공(201) · role 위조='developer' 무시 → player/pending",
          r.status_code == 201 and d.get("role") == "player" and d.get("status") == "pending", f"{r.status_code} {d}")
    r, d = register("철수", "19910101", "남")
    check("중복 이름 가입 → 409", r.status_code == 409 and d.get("code") == "username_taken", f"{r.status_code} {d}")
    check("중복 아이디 오류 문구", d.get("error") == "이미 사용 중인 아이디입니다. 다른 이름(아이디)을 입력해 주세요.", str(d.get("error")))
    r, d = register("  철수  ", "19910101", "남")
    check("앞뒤 공백을 붙인 동일 아이디 가입 → 409", r.status_code == 409 and d.get("code") == "username_taken", f"{r.status_code} {d}")
    r, d = register("Alice", "19900105", "여")
    check("영문 아이디 최초 가입 → 201", r.status_code == 201)
    r, d = register(" alice ", "19900106", "여")
    check("대소문자·공백 변형( alice ) 중복 가입 → 409", r.status_code == 409, f"{r.status_code} {d}")
    r, d = register("ALICE", "19900107", "여")
    check("대소문자 변형(ALICE) 중복 가입 → 409", r.status_code == 409)
    conn = sqlite3.connect(dtl.db_path())
    idx = conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND name='idx_users_name_ci'").fetchone()
    conn.close()
    check("SQLite 대소문자 무시 유니크 인덱스 idx_users_name_ci 존재", bool(idx))
    r, d = register("x", "19910101", "남")
    check("잘못된 이름(1자) → 400", r.status_code == 400 and d.get("code") == "invalid_username")
    r, d = register("테스트여성", "1991010", "여")
    check("생년월일 7자리 → 400", r.status_code == 400 and d.get("code") == "invalid_birth")
    r, d = register("테스트여성", "19910101", "기타")
    check("성별 잘못된 값 → 400", r.status_code == 400 and d.get("code") == "invalid_gender")

    r, d = login("철수", "19910101")
    check("승인 전 선수 로그인 → 403 pending 차단", r.status_code == 403 and d.get("code") == "pending", f"{r.status_code} {d}")

    # 나머지 선수 가입
    for name, birth, gender in players[1:]:
        r, d = register(name, birth, gender)
        assert r.status_code == 201, (name, r.status_code, d)

    # =====================================================================
    print("\n== 4. 개발자 권한: 승인 · 회원 목록(개인정보) · 운영진 지정 ==")
    r, d = req("GET", "/api/admin/users", token=dev_token)
    users = {u["name"]: u for u in d.get("users", [])}
    check("개발자 GET /api/admin/users → 200, 생년월일·성별 포함",
          r.status_code == 200 and users.get("철수", {}).get("birth_date") == "19910101" and users.get("철수", {}).get("gender") == "남")
    check("개발자 계정이 목록에 developer/approved 로 존재", users.get(TEST_ADMIN_ID, {}).get("role") == "developer" and users.get(TEST_ADMIN_ID, {}).get("status") == "approved")

    ids = {name: u["id"] for name, u in users.items()}

    # 철수 승인 → 로그인
    r, d = req("POST", f"/api/admin/users/{ids['철수']}/approve", token=dev_token)
    check("개발자 승인 처리 → 200", r.status_code == 200 and d.get("status") == "approved")
    r, d = login("철수", "19910101")
    check("승인 후 철수 로그인 성공 · role=player", r.status_code == 200 and d["user"]["role"] == "player")
    tok_chul = d["token"]

    # 철수를 운영진으로 승격 (세션 정리됨)
    r, d = req("POST", f"/api/admin/users/{ids['철수']}/role", {"role": "staff"}, token=dev_token)
    check("개발자: 철수 선수→운영진 승격 200", r.status_code == 200 and d.get("role") == "staff")
    r, d = req("GET", "/api/me", token=tok_chul)
    check("역할 변경 후 기존 세션 정리(재로그인 필요)", d.get("authenticated") is False)

    # 남은 선수들 승인 (개발자)
    for name in ["영희", "지수", "현우", "서연", "도윤"]:
        r, _ = req("POST", f"/api/admin/users/{ids[name]}/approve", token=dev_token)
        assert r.status_code == 200
    # 민수는 운영진이 승인하도록 pending 유지

    # =====================================================================
    print("\n== 5. 운영진(staff) 확대 권한 ==")
    r, d = login("철수", "19910101")
    check("운영진 로그인 성공(role=staff)", r.status_code == 200 and d["user"]["role"] == "staff")
    staff_token = d["token"]

    r, d = req("GET", "/api/staff/users", token=staff_token)
    su = {u["name"]: u for u in d.get("users", [])}
    check("운영진 GET /api/staff/users → 200, 개인정보(birth_date·gender) 조회 가능",
          r.status_code == 200 and su.get("영희", {}).get("birth_date") == "19920202" and su.get("영희", {}).get("gender") == "여",
          str(su.get("영희")))
    check("운영진 회원 목록 응답은 모두에게 생년월일·성별 포함", all("birth_date" in u and "gender" in u for u in d.get("users", [])))
    check("운영진 목록 정렬: developer → staff → player", [u["role"] for u in d.get("users", [])][:2] == ["developer", "staff"])

    # 운영진: 대기 선수 승인/거절
    r, d = req("POST", f"/api/staff/users/{ids['민수']}/approve", token=staff_token)
    check("운영진: 선수(민수) 승인 → 200", r.status_code == 200 and d.get("status") == "approved")
    r, d = register("거절될사람", "19980808", "남")
    r, d = req("GET", "/api/staff/users", token=staff_token)
    rej_id = next(u["id"] for u in d["users"] if u["name"] == "거절될사람")
    r, d = req("POST", f"/api/staff/users/{rej_id}/reject", token=staff_token)
    check("운영진: 선수 가입 거절 → 200 rejected", r.status_code == 200 and d.get("status") == "rejected")
    r, d = login("거절될사람", "19980808")
    check("거절된 선수 로그인 → 403", r.status_code == 403 and d.get("code") == "rejected")

    # 운영진: player → staff 승격, staff → player 해제
    r, d = req("POST", f"/api/staff/users/{ids['영희']}/role", {"role": "staff"}, token=staff_token)
    check("운영진: 선수(영희) → 운영진 승격 200", r.status_code == 200 and d.get("role") == "staff")
    r, d = req("POST", f"/api/staff/users/{ids['영희']}/role", {"role": "player"}, token=staff_token)
    check("운영진: 운영진(영희) → 선수 해제 200", r.status_code == 200 and d.get("role") == "player")
    r, d = req("POST", f"/api/staff/users/{ids['영희']}/role", {"role": "developer"}, token=staff_token)
    check("운영진: 'developer' 로 권한 변경 시도 → 400 거부", r.status_code == 400)

    # 운영진: 다른 운영진 탈퇴 성공
    r, d = login("영희", "19920202")
    tok_young_old = d.get("token")  # 영희는 player 로 돌아갔으니 로그인 가능
    r, d = req("POST", f"/api/staff/users/{ids['민수']}/role", {"role": "staff"}, token=staff_token)
    check("운영진: 민수 → 운영진 승격 200", r.status_code == 200 and d.get("role") == "staff")
    r, d = req("DELETE", f"/api/staff/users/{ids['민수']}", token=staff_token)
    check("운영진: 다른 운영진(민수) 탈퇴 → 200", r.status_code == 200, f"{r.status_code} {d}")
    r, d = login("민수", "19930303")
    check("탈퇴한 운영진 로그인 불가 → 401", r.status_code == 401)

    # 운영진: 선수 탈퇴
    r, d = register("탈퇴할선수", "19990909", "여")
    r, d = req("GET", "/api/staff/users", token=staff_token)
    gone_id = next(u["id"] for u in d["users"] if u["name"] == "탈퇴할선수")
    r, d = req("POST", f"/api/staff/users/{gone_id}/approve", token=staff_token)
    r, d = req("DELETE", f"/api/staff/users/{gone_id}", token=staff_token)
    check("운영진: 선수 탈퇴 → 200", r.status_code == 200)
    r, d = req("GET", "/api/staff/users", token=staff_token)
    check("탈퇴한 선수는 목록에서 제거", all(u["name"] != "탈퇴할선수" for u in d["users"]))

    # ★ 운영진 → 개발자 계정 조작은 전부 403
    r, d = req("DELETE", f"/api/staff/users/{dev_id}", token=staff_token)
    check("★ 운영진이 개발자 탈퇴 시도 → 403 차단", r.status_code == 403 and d.get("code") == "forbidden", f"{r.status_code} {d}")
    r, d = req("POST", f"/api/staff/users/{dev_id}/reject", token=staff_token)
    check("★ 운영진이 개발자 거절 시도 → 403 차단", r.status_code == 403, f"{r.status_code} {d}")
    r, d = req("POST", f"/api/staff/users/{dev_id}/role", {"role": "player"}, token=staff_token)
    check("★ 운영진이 개발자 강등(권한 변경) 시도 → 403 차단", r.status_code == 403, f"{r.status_code} {d}")
    r, d = req("POST", f"/api/staff/users/{dev_id}/approve", token=staff_token)
    check("★ 운영진이 개발자 계정 approve 시도 → 403 차단", r.status_code == 403, f"{r.status_code} {d}")

    # 운영진은 개발자 전용 API(전체 전적/개인정보 관리/경기 강제 삭제) 접근 불가
    r, d = req("GET", "/api/admin/users", token=staff_token)
    check("운영진: 개발자 전용 /api/admin/users → 403", r.status_code == 403 and d.get("code") == "developer_required")
    r, d = req("GET", f"/api/admin/records?user_id={ids['영희']}", token=staff_token)
    check("운영진: 개발자 전용 타인 전적 상세 /api/admin/records → 403", r.status_code == 403)
    r, d = req("GET", f"/api/records/target?role=opponent&key=u:{ids['영희']}&user_id={ids['영희']}", token=staff_token)
    check("운영진: 타인 전적 상세(/api/records/target?user_id=남) → 403", r.status_code == 403)
    r, d = req("DELETE", "/api/admin/matches/999999", token=staff_token)
    check("운영진: /api/admin/matches 삭제 → 403", r.status_code == 403)

    # 개발자 계정 자체 보호
    r, d = req("DELETE", f"/api/admin/users/{dev_id}", token=dev_token)
    check("개발자 계정 탈퇴 시도(개발자 본인 포함) → 403", r.status_code == 403)
    r, d = req("POST", f"/api/admin/users/{dev_id}/role", {"role": "player"}, token=dev_token)
    check("개발자 계정 권한 변경 시도 → 403", r.status_code == 403)
    r, d = req("POST", f"/api/admin/users/{dev_id}/reject", token=dev_token)
    check("개발자 계정 거절 시도 → 403", r.status_code == 403)

    # =====================================================================
    print("\n== 6. 선수(player) 권한 차단 ==")
    r, d = login("지수", "19940404")
    check("선수 지수 로그인 성공", r.status_code == 200 and d["user"]["role"] == "player")
    tok_ji = d["token"]
    for path, method, body in [
        ("/api/admin/users", "GET", None),
        ("/api/staff/users", "GET", None),
        ("/api/admin/records?user_id=1", "GET", None),
        (f"/api/staff/users/{ids['영희']}/role", "POST", {"role": "staff"}),
        (f"/api/staff/users/{ids['영희']}/approve", "POST", None),
        (f"/api/staff/users/{ids['영희']}", "DELETE", None),
        (f"/api/admin/users/{ids['영희']}/role", "POST", {"role": "staff"}),
        (f"/api/records/target?role=opponent&key=u:{ids['영희']}&user_id={ids['영희']}", "GET", None),
        (f"/api/admin/users/{ids['영희']}/reset-password", "POST", None),
    ]:
        r, d = req(method, path, body, token=tok_ji)
        check(f"선수 접근 차단 {method} {path.split('?')[0]} → 403", r.status_code == 403, f"{r.status_code} {d}")

    # =====================================================================
    print("\n== 7. 개인정보 수정 (PATCH /api/me/profile) ==")
    # 선수 지수: 이름·생년월일·성별 변경 + role 위조 시도
    r, d = req("PATCH", "/api/me/profile",
               {"name": "지수2", "birth_date": "20010101", "gender": "남", "role": "developer", "status": "approved"},
               token=tok_ji)
    check("선수 본인 정보 수정 → 200, role/status 위조 무시",
          r.status_code == 200 and d["user"]["name"] == "지수2" and d["user"]["role"] == "player" and d["user"]["status"] == "approved"
          and d["user"]["birth_date"] == "20010101" and d["user"]["gender"] == "남", f"{r.status_code} {d}")
    r, d = login("지수2", "20010101")
    check("선수: 새 이름 + 새 생년월일로 재로그인 성공", r.status_code == 200 and d["user"]["name"] == "지수2")
    tok_ji = d["token"]
    r, d = login("지수2", "19940404")
    check("선수: 옛 생년월일 로그인 실패 → 401", r.status_code == 401)
    r, d = login("지수", "20010101")
    check("선수: 옛 이름 로그인 실패 → 401", r.status_code == 401)

    # 운영진 철수: 본인 정보 수정
    r, d = req("PUT", "/api/me/profile", {"name": "철수운영", "birth_date": "19900102", "gender": "남"}, token=staff_token)
    check("운영진 본인 정보 수정(PUT) → 200", r.status_code == 200 and d["user"]["name"] == "철수운영" and d["user"]["role"] == "staff")
    r, d = login("철수운영", "19900102")
    check("운영진: 새 이름 + 새 생년월일 재로그인 성공(role=staff 유지)", r.status_code == 200 and d["user"]["role"] == "staff")
    staff_token = d["token"]
    r, d = login("철수운영", "19910101")
    check("운영진: 옛 생년월일 로그인 실패 → 401", r.status_code == 401)

    # 개발자: 본인 정보 수정 (마지막에 이름/비밀번호를 원복하지 않고 새 값 기준으로 이후 검증)
    r, d = req("PATCH", "/api/me/profile", {"name": "오늘개발", "birth_date": "19900103", "gender": "남"}, token=dev_token)
    check("개발자 본인 정보 수정 → 200, role=developer 유지", r.status_code == 200 and d["user"]["name"] == "오늘개발" and d["user"]["role"] == "developer")
    r, d = login("오늘개발", "19900103")
    check("개발자: 새 이름 + 새 생년월일 재로그인 성공", r.status_code == 200 and d["user"]["role"] == "developer")
    dev_token = d["token"]
    r, d = login("오늘개발", TEST_ADMIN_BIRTH)
    check("개발자: 옛 생년월일 로그인 실패 → 401", r.status_code == 401)

    # 중복 이름 409 (지수2 → 영희)
    r, d = req("PATCH", "/api/me/profile", {"name": "영희"}, token=tok_ji)
    check("이미 있는 이름으로 수정 → 409", r.status_code == 409 and d.get("code") == "username_taken", f"{r.status_code} {d}")
    check("수정 중복 오류 문구", d.get("error") == "이미 사용 중인 아이디입니다. 다른 이름(아이디)을 입력해 주세요.", str(d.get("error")))
    r, d = req("PATCH", "/api/me/profile", {"name": " 영희 "}, token=tok_ji)
    check("공백 포함 중복 이름도 409", r.status_code == 409)
    r, d = req("PATCH", "/api/me/profile", {"name": "ALICE"}, token=tok_ji)
    check("대소문자 변형(alice 가입자)으로 수정 → 409", r.status_code == 409, f"{r.status_code} {d}")
    r, d = req("PATCH", "/api/me/profile", {"name": " alice "}, token=tok_ji)
    check("대소문자·공백 변형( alice )으로 수정 → 409", r.status_code == 409)
    # 잘못된 값
    r, d = req("PATCH", "/api/me/profile", {"birth_date": "2001-13-40"}, token=tok_ji)
    check("잘못된 생년월일 → 400", r.status_code == 400 and d.get("code") == "invalid_birth")
    r, d = req("PATCH", "/api/me/profile", {"gender": "X"}, token=tok_ji)
    check("잘못된 성별 → 400", r.status_code == 400 and d.get("code") == "invalid_gender")
    r, d = req("PATCH", "/api/me/profile", {"name": "지수2"})
    check("로그인 없이 개인정보 수정 → 401", r.status_code == 401)
    # 생년월일만 바꾸면 비밀번호 해시·salt 새로 갱신되는지 DB로 직접 확인
    conn = sqlite3.connect(dtl.db_path())
    before = conn.execute("SELECT birth_hash, birth_salt FROM users WHERE id = ?", (ids["지수"],)).fetchone()
    conn.close()
    r, d = req("PATCH", "/api/me/profile", {"birth_date": "20020202"}, token=tok_ji)
    conn = sqlite3.connect(dtl.db_path())
    after = conn.execute("SELECT birth_hash, birth_salt FROM users WHERE id = ?", (ids["지수"],)).fetchone()
    conn.close()
    check("생년월일 변경 시 비밀번호 해시 + 새 salt 재생성", r.status_code == 200 and before[0] != after[0] and before[1] != after[1])
    r, d = login("지수2", "20020202")
    check("바뀐 생년월일로 로그인 성공", r.status_code == 200)
    tok_ji = d["token"]
    r, d = req("GET", "/api/me", token=tok_ji)
    check("/api/me 에 수정된 이름·생년월일·성별·가입일 반영",
          d["user"]["name"] == "지수2" and d["user"]["birth_date"] == "20020202" and d["user"]["gender"] == "남" and bool(d["user"].get("created_at")))

    # 다시 영희/현우/서연/도윤 토큰 준비
    toks = {}
    for nm, bd in [("영희", "19920202"), ("현우", "19950505"), ("서연", "19960606"), ("도윤", "19970707")]:
        r, d = login(nm, bd)
        assert r.status_code == 200, (nm, r.status_code, d)
        toks[nm] = d["token"]

    # =====================================================================
    print("\n== 8. 경기 등록(복식/단식) · 랭킹 +3/+1 · Top5/전체 ==")
    # 복식 1: 지수2 + 영희 vs 현우 + 서연 → win, 스코어 6:4
    r, d = req("POST", "/api/matches", {
        "played_on": "2026-12-20", "match_type": "doubles",
        "partner": {"user_id": ids["영희"]},
        "opponents": [{"user_id": ids["현우"]}, {"user_id": ids["서연"]}],
        "result": "win", "score": "6:4", "court": "의정부 A코트", "memo": "복식 승리"
    }, token=tok_ji)
    check("복식 경기 등록 → 201", r.status_code == 201, f"{r.status_code} {d}")
    # 복식 2: 지수2 + 영희 vs 현우 + 서연 → loss (스코어 3:6)
    r, d = req("POST", "/api/matches", {
        "played_on": "2026-12-21", "match_type": "doubles",
        "partner": {"user_id": ids["영희"]},
        "opponents": [{"user_id": ids["현우"]}, {"user_id": ids["서연"]}],
        "result": "loss", "score": "3:6", "court": "의정부 B코트", "memo": "복식 패배"
    }, token=tok_ji)
    check("복식 패배 경기 등록 → 201", r.status_code == 201)
    # 단식 1: 지수2 vs 현우 → win 10:7
    r, d = req("POST", "/api/matches", {
        "played_on": "2026-12-22", "match_type": "singles",
        "opponents": [{"user_id": ids["현우"]}],
        "result": "win", "score": "10:7", "court": "실내코트", "memo": "단식"
    }, token=tok_ji)
    check("단식 경기 등록 → 201", r.status_code == 201)
    # 단식 2: 현우 vs 도윤 → win (지수와 무관)
    r, d = req("POST", "/api/matches", {
        "played_on": "2026-12-23", "match_type": "singles",
        "opponents": [{"user_id": ids["도윤"]}],
        "result": "win", "score": "6:2", "court": "실외코트", "memo": ""
    }, token=toks["현우"])
    check("선수(현우) 단식 등록 → 201", r.status_code == 201)
    # 단식 3: 서연 vs 도윤 → loss for 서연 (도윤 win)
    r, d = req("POST", "/api/matches", {
        "played_on": "2026-12-24", "match_type": "singles",
        "opponents": [{"user_id": ids["도윤"]}],
        "result": "loss", "score": "4:6", "court": "", "memo": ""
    }, token=toks["서연"])
    check("선수(서연) 단식 패배 등록 → 201", r.status_code == 201)
    # 지인(비회원) 상대 등록
    r, d = req("POST", "/api/matches", {
        "played_on": "2026-12-25", "match_type": "singles",
        "opponents": [{"name": "게스트A"}],
        "result": "win", "score": "6:1", "court": "", "memo": "지인 상대"
    }, token=toks["도윤"])
    check("비회원(지인) 상대 경기 등록 → 201", r.status_code == 201)

    # 잘못된 경기 입력
    r, d = req("POST", "/api/matches", {"played_on": "2026-12-25", "match_type": "doubles",
                                         "partner": {"user_id": ids["영희"]}, "opponents": [{"user_id": ids["현우"]}],
                                         "result": "win"}, token=tok_ji)
    check("복식인데 상대 1명 → 400", r.status_code == 400 and d.get("code") == "invalid_participants")
    r, d = req("POST", "/api/matches", {"played_on": "2026-12-25", "match_type": "singles",
                                         "opponents": [{"user_id": ids["지수"]}], "result": "win"}, token=tok_ji)
    check("본인을 상대로 등록 → 400", r.status_code == 400)

    # 랭킹 계산 검증:
    #   복식1(지수2·영희 승 +3 / 현우·서연 패 +1)
    #   복식2(지수2·영희 패 +1 / 현우·서연 승 +3)
    #   단식1(지수2 승 +3 / 현우 패 +1)
    #   단식2(현우 승 +3 / 도윤 패 +1)
    #   단식3(서연 패 +1 / 도윤 승 +3)
    #   단식4(도윤 승 +3 / 게스트A 무시)
    #  지수2: 3+1+3 = 7 (승2 패1)
    #  영희: 3+1 = 4 (승1 패1)
    #  현우: 1+3+1+3 = 8 (승2 패2)
    #  서연: 1+3+1 = 5 (승1 패2)
    #  도윤: 1+3+3 = 7 (승2 패1)
    #  철수운영: 0, 오늘개발: 0
    r, d = req("GET", "/api/ranking?type=all", token=tok_ji)
    rk = {e["name"]: e for e in d.get("ranking", [])}
    check("랭킹 응답 200 · Cache-Control no-store", r.status_code == 200 and r.headers.get("Cache-Control") == "no-store")
    check("랭킹 점수: 승리 +3 / 패배 +1 (현우8·지수2 7·도윤7·서연5·영희4)",
          rk["현우"]["points"] == 8 and rk["지수2"]["points"] == 7 and rk["도윤"]["points"] == 7 and rk["서연"]["points"] == 5 and rk["영희"]["points"] == 4,
          str({k: (v["points"], v["wins"], v["losses"]) for k, v in rk.items()}))
    check("랭킹 승/패 수 정확", rk["지수2"]["wins"] == 2 and rk["지수2"]["losses"] == 1 and rk["현우"]["wins"] == 2 and rk["현우"]["losses"] == 2)
    # 동률(지수2 7점 2승 / 도윤 7점 2승 → 같은 순위)
    order = [e["name"] for e in d["ranking"]]
    check("랭킹 정렬: 점수순, 동률(점수·승수) 동일 순위",
          order[0] == "현우" and rk["지수2"]["rank"] == rk["도윤"]["rank"] == 2 and rk["서연"]["rank"] == 4 and rk["영희"]["rank"] == 5,
          str([(e["rank"], e["name"], e["points"]) for e in d["ranking"]]))
    check("랭킹 top5 는 5명, 전체는 7명(개발자 포함 승인 회원)", len(d["top5"]) == 5 and len(d["ranking"]) == 7, f"top5={len(d['top5'])} all={len(d['ranking'])}")
    check("랭킹 항목에 개인정보(생년월일·성별) 없음", all("birth_date" not in e and "gender" not in e for e in d["ranking"]))
    check("랭킹 항목: rank/name/points/아바타 메타 포함", all(k in d["top5"][0] for k in ("rank", "name", "points", "has_avatar")))
    check("내 랭킹(me) 표시", d.get("me", {}).get("name") == "지수2" and d["me"]["is_me"] is True)
    r, d = req("GET", "/api/ranking?type=doubles", token=tok_ji)
    rk_d = {e["name"]: e for e in d["ranking"]}
    check("복식 랭킹: 현우4·지수2 4·영희4·서연4 (복식만 반영)",
          rk_d["현우"]["points"] == 4 and rk_d["지수2"]["points"] == 4 and rk_d["영희"]["points"] == 4 and rk_d["서연"]["points"] == 4 and rk_d["도윤"]["points"] == 0,
          str({k: v["points"] for k, v in rk_d.items()}))
    r, d = req("GET", "/api/ranking?type=singles", token=tok_ji)
    rk_s = {e["name"]: e for e in d["ranking"]}
    check("단식 랭킹: 현우4·도윤7·지수2 3·서연1",
          rk_s["현우"]["points"] == 4 and rk_s["도윤"]["points"] == 7 and rk_s["지수2"]["points"] == 3 and rk_s["서연"]["points"] == 1,
          str({k: v["points"] for k, v in rk_s.items()}))
    check("랭킹 top5 우선 정렬(전체는 전체 목록)", [e["name"] for e in d["top5"]] == [e["name"] for e in d["ranking"][:5]])

    # =====================================================================
    print("\n== 9. 전적 통계 · 대상자별 상세(스코어 포함) ==")
    r, d = req("GET", "/api/records?type=all", token=tok_ji)
    check("내 전적 조회 200 · 요약(3경기 2승 1패)", r.status_code == 200 and d["summary"]["total"] == 3 and d["summary"]["wins"] == 2 and d["summary"]["losses"] == 1,
          str(d.get("summary")))
    opps = {e["key"]: e for e in d["opponents"]}
    huns = opps[f"u:{ids['현우']}"]
    seo = opps[f"u:{ids['서연']}"]
    check("상대별 전적: 현우(3전 2승 1패) · 서연(2전 1승 1패)",
          huns["matches"] == 3 and huns["wins"] == 2 and huns["losses"] == 1 and seo["matches"] == 2 and seo["wins"] == 1)
    parts = {e["key"]: e for e in d["partners"]}
    check("파트너별 전적: 영희(2전 1승 1패)", parts[f"u:{ids['영희']}"]["matches"] == 2 and parts[f"u:{ids['영희']}"]["wins"] == 1)
    hl = d.get("highlights", {})
    check("하이라이트(최다 만남·최고 승률·최저 승률) 계산", hl.get("most_met", {}).get("names") == ["현우"] and hl.get("best_rate", {}).get("names") == ["현우"] and hl.get("worst_rate", {}).get("names") == ["서연"],
          str(hl))
    r, d = req("GET", f"/api/records/target?role=opponent&key=u:{ids['현우']}", token=tok_ji)
    check("상대(현우) 탭 상세: 3경기, 날짜·단/복식·승/패·스코어·코트·메모 포함",
          r.status_code == 200 and d["name"] == "현우" and len(d["matches"]) == 3
          and {m["score"] for m in d["matches"]} == {"6:4", "3:6", "10:7"}
          and all(k in d["matches"][0] for k in ("played_on", "match_type", "result", "score", "court", "memo")),
          f"{r.status_code} {d.get('matches')}")
    r, d = req("GET", f"/api/records/target?role=partner&key=u:{ids['영희']}", token=tok_ji)
    check("파트너(영희) 탭 상세: 2경기 · 복식만 · 스코어 6:4/3:6",
          r.status_code == 200 and len(d["matches"]) == 2 and all(m["match_type"] == "doubles" for m in d["matches"])
          and {m["score"] for m in d["matches"]} == {"6:4", "3:6"})
    r, d = req("GET", "/api/records?type=doubles", token=tok_ji)
    check("복식 필터 전적(2경기 1승 1패)", d["summary"]["total"] == 2 and d["summary"]["wins"] == 1)
    r, d = req("GET", "/api/records?type=singles", token=tok_ji)
    check("단식 필터 전적(1경기 1승 0패)", d["summary"]["total"] == 1 and d["summary"]["wins"] == 1)
    # 상대(현우) 시선에서 본 전적: 지수와의 단식은 현우 패배
    r, d = req("GET", "/api/records?type=all", token=toks["현우"])
    opps_h = {e["key"]: e for e in d["opponents"]}
    check("상대 시선 전적도 대칭으로 정확(현우→지수2: 3전 1승 2패)",
          opps_h[f"u:{ids['지수']}"]["matches"] == 3 and opps_h[f"u:{ids['지수']}"]["wins"] == 1 and opps_h[f"u:{ids['지수']}"]["losses"] == 2, str(opps_h.get(f"u:{ids['지수']}")))
    # 경기 수정/삭제 (본인)
    r, d = req("GET", "/api/records?type=all", token=tok_ji)
    mid = [m["id"] for m in d["matches"] if m["match_type"] == "singles"][0]
    r, d = req("PUT", f"/api/matches/{mid}", {
        "played_on": "2026-12-22", "match_type": "singles", "opponents": [{"user_id": ids["현우"]}],
        "result": "win", "score": "10:8", "court": "실내코트", "memo": "점수 수정"
    }, token=tok_ji)
    check("본인 경기 수정 → 200", r.status_code == 200)
    r, d = req("PUT", f"/api/matches/{mid}", {"played_on": "2026-12-22", "match_type": "singles",
                                               "opponents": [{"user_id": ids["현우"]}], "result": "win"}, token=toks["현우"])
    check("남이 등록한 경기 수정 → 403", r.status_code == 403)
    r, d = req("DELETE", f"/api/matches/{mid}", token=toks["현우"])
    check("남이 등록한 경기 삭제 → 403", r.status_code == 403)
    r, d = req("GET", f"/api/records/target?role=opponent&key=u:{ids['현우']}", token=tok_ji)
    check("수정한 스코어(10:8)가 상세에 반영", any(m["score"] == "10:8" and m["memo"] == "점수 수정" for m in d["matches"]))

    # 개발자: 전체 회원 전적 조회 / 경기 삭제
    r, d = req("GET", f"/api/admin/records?user_id={ids['도윤']}", token=dev_token)
    check("개발자 타인 전적 상세 조회 → 200 + 랭킹 정보", r.status_code == 200 and d["user"]["name"] == "도윤" and d.get("ranking", {}).get("points") == 7,
          f"{r.status_code} {d.get('ranking')}")
    check("개발자 조회 경기는 deletable=true", all(m.get("deletable") for m in d["matches"]))

    # =====================================================================
    print("\n== 9-2. 미가입 지인 → 가입 회원 연결 (단건 수정 / 일괄 연결 / 스킵 / 권한) ==")
    # 지인 경기 몇 개 더 등록(지수2·현우·서연·영희)
    r, d = req("POST", "/api/matches", {"played_on": "2026-12-26", "match_type": "singles",
                                         "opponents": [{"name": "게스트B"}], "result": "win", "score": "6:3"}, token=tok_ji)
    check("지수2: 지인(게스트B) 단식 등록 → 201", r.status_code == 201)
    r, d = req("POST", "/api/matches", {"played_on": "2026-12-26", "match_type": "singles",
                                         "opponents": [{"name": "게스트C"}], "result": "win", "score": "6:1"}, token=toks["현우"])
    check("현우: 지인(게스트C) 단식 등록 → 201", r.status_code == 201)
    r, d = req("POST", "/api/matches", {"played_on": "2026-12-26", "match_type": "singles",
                                         "opponents": [{"name": "게스트C"}], "result": "win", "score": "6:2"}, token=toks["서연"])
    check("서연: 같은 지인 이름(게스트C) 단식 등록 → 201", r.status_code == 201)
    r, d = req("POST", "/api/matches", {"played_on": "2026-12-26", "match_type": "singles",
                                         "opponents": [{"name": "게스트D"}], "result": "win", "score": "6:0"}, token=toks["영희"])
    check("영희: 지인(게스트D) 단식 등록 → 201", r.status_code == 201)

    # 지인 목록: player 는 본인 참여 경기만, staff/개발자는 전체
    r, d = req("GET", "/api/matches/guests", token=tok_ji)
    gnames = {g["name"]: g for g in d.get("guests", [])}
    check("지인 목록(player 지수2) → scope=mine, 본인 경기 지인만 (게스트A·C·D 없음)",
          r.status_code == 200 and d.get("scope") == "mine" and "게스트B" in gnames and "게스트A" not in gnames and "게스트C" not in gnames and "게스트D" not in gnames,
          str(list(gnames.keys())))
    check("지인 항목: 이름·경기수·최근 날짜", gnames.get("게스트B", {}).get("matches") == 1 and gnames.get("게스트B", {}).get("last_played") == "2026-12-26")
    r, d = req("GET", "/api/matches/guests", token=staff_token)
    sg = {g["name"]: g for g in d.get("guests", [])}
    check("지인 목록(운영진) → scope=all, 전체 경기의 지인 + 경기 수 집계(게스트C 2경기)",
          d.get("scope") == "all" and sg.get("게스트C", {}).get("matches") == 2 and "게스트A" in sg and "게스트D" in sg, str(sg))
    r, d = req("GET", "/api/matches/guests", token=dev_token)
    check("지인 목록(개발자) → scope=all", r.status_code == 200 and d.get("scope") == "all")

    # ★ 권한: player 는 본인 참여 경기만 연결 가능 — 남의 경기 지인(게스트D)을 연결 시도해도 0건
    r, d = req("POST", "/api/matches/link-guest", {"guest_name": "게스트D", "target_user_id": ids["도윤"]}, token=tok_ji)
    check("★ 선수(지수2)가 남의 경기 지인 연결 시도 → linked=0 (변경 없음)", r.status_code == 200 and d.get("linked") == 0 and d.get("skipped") == 0, f"{r.status_code} {d}")
    r, d = req("GET", "/api/matches/guests", token=staff_token)
    check("남의 경기(영희)의 게스트D는 그대로 남아 있음", any(g["name"] == "게스트D" and g["matches"] == 1 for g in d["guests"]))

    # 선수가 본인 경기 지인을 다른 가입 회원에게 연결 → 성공 + 랭킹 반영
    r, d = req("GET", "/api/ranking?type=all", token=dev_token)
    before_rk = {e["name"]: e for e in d["ranking"]}
    r, d = req("POST", "/api/matches/link-guest", {"guest_name": "  게스트D ", "target_user_id": ids["도윤"]}, token=toks["영희"])
    check("선수(영희): 본인 경기 지인 '게스트D'(공백 포함) → 도윤 연결 200 · linked=1", r.status_code == 200 and d.get("linked") == 1 and d.get("target", {}).get("name") == "도윤", f"{r.status_code} {d}")
    r, d = req("GET", "/api/ranking?type=all", token=dev_token)
    after_rk = {e["name"]: e for e in d["ranking"]}
    check("연결 즉시 랭킹 재계산: 도윤 +1점(패배 1회 추가)",
          after_rk["도윤"]["points"] == before_rk["도윤"]["points"] + 1 and after_rk["도윤"]["losses"] == before_rk["도윤"]["losses"] + 1,
          f"{before_rk['도윤']} → {after_rk['도윤']}")
    r, d = req("GET", "/api/records/target?role=opponent&key=g:게스트d", token=toks["영희"])
    check("연결 후 '게스트D' 상대로 검색하면 경기 없음(회원으로 바뀜)", r.status_code == 200 and len(d["matches"]) == 0)
    r, d = req("GET", f"/api/records/target?role=opponent&key=u:{ids['도윤']}", token=toks["영희"])
    check("영희 전적에 도윤(1경기)이 상대로 연결됨", len(d["matches"]) == 1 and d["matches"][0]["score"] == "6:0")

    # 운영진: 전체 경기 연결 가능 (도윤의 '게스트A' → 영희)
    r, d = req("POST", "/api/matches/link-guest", {"guest_name": "게스트A", "target_user_id": ids["영희"]}, token=staff_token)
    check("운영진: 남의 경기(도윤) 지인 '게스트A' → 영희 연결 200 · linked=1", r.status_code == 200 and d.get("linked") == 1, f"{r.status_code} {d}")
    r, d = req("GET", "/api/records/target?role=opponent&key=u:" + str(ids["영희"]), token=toks["도윤"])
    check("도윤 전적: 게스트A 경기가 영희와의 경기로 바뀜(스코어 6:1 유지)",
          any(m["score"] == "6:1" and m["memo"] == "지인 상대" for m in d["matches"]), str(d.get("matches")))

    # 개발자: 전체 경기 연결 + 중복(이미 참여한 경기) 스킵
    r, d = req("POST", "/api/matches/link-guest", {"guest_name": "게스트C", "target_user_id": ids["현우"]}, token=dev_token)
    check("개발자: '게스트C' → 현우 연결 → linked=1 · skipped=1 (현우가 이미 뛴 경기 스킵)",
          r.status_code == 200 and d.get("linked") == 1 and d.get("skipped") == 1, f"{r.status_code} {d}")
    r, d = req("GET", "/api/matches/guests", token=dev_token)
    check("연결 후 '게스트C' 잔여 = 중복 스킵된 1건만(서연 경기는 연결돼 사라짐)",
          any(g["name"] == "게스트C" and g["matches"] == 1 for g in d["guests"]), str(d.get("guests")))
    r, d = req("GET", "/api/ranking?type=all", token=dev_token)
    rk2 = {e["name"]: e for e in d["ranking"]}
    # 현우: 11점(3승2패) → 게스트C 경기 중 서연 경기 연결로 패 1회 추가 → 12점 3승3패
    check("스킵된 경기(현우 본인 승)는 점수 변화 없고, 연결된 1경기(서연전 패)만 +1 반영",
          rk2["현우"]["points"] == 12 and rk2["현우"]["wins"] == 3 and rk2["현우"]["losses"] == 3, str(rk2["현우"]))

    # 단건 경기 수정으로 지인 → 가입 회원 교체
    r, d = req("POST", "/api/matches", {"played_on": "2026-12-26", "match_type": "singles",
                                         "opponents": [{"name": "단건지인"}], "result": "win", "score": "7:5", "memo": "단건"}, token=tok_ji)
    one_id = d.get("id")
    r, d = req("GET", f"/api/records/target?role=opponent&key=u:{ids['도윤']}", token=tok_ji)
    before_do = len(d["matches"])
    r, d = req("PUT", f"/api/matches/{one_id}", {"played_on": "2026-12-26", "match_type": "singles",
                                                   "opponents": [{"user_id": ids["도윤"]}], "result": "win", "score": "7:5", "memo": "단건 수정"}, token=tok_ji)
    check("단건 경기 수정에서 지인(단건지인) → 가입 회원(도윤)으로 교체 저장 200", r.status_code == 200, f"{r.status_code} {d}")
    r, d = req("GET", f"/api/records/target?role=opponent&key=u:{ids['도윤']}", token=tok_ji)
    check("도윤 상대 상세에 새로 연결된 1경기 추가(스코어 7:5·메모 유지)", len(d["matches"]) == before_do + 1 and any(m["score"] == "7:5" and m["memo"] == "단건 수정" for m in d["matches"]))
    r, d = req("GET", "/api/matches/guests", token=dev_token)
    check("단건지인은 지인 목록에서 사라짐", all(g["name"] != "단건지인" for g in d["guests"]))
    r, d = req("GET", "/api/ranking?type=all", token=dev_token)
    rk3 = {e["name"]: e for e in d["ranking"]}
    check("최종 랭킹 점수(지수2 13·현우 12·도윤 9·영희 8·서연 8 동률·개발자/운영진 0)",
          rk3["지수2"]["points"] == 13 and rk3["현우"]["points"] == 12 and rk3["도윤"]["points"] == 9
          and rk3["영희"]["points"] == 8 and rk3["서연"]["points"] == 8 and rk3["영희"]["rank"] == rk3["서연"]["rank"] == 4,
          str({k: (v["rank"], v["points"], v["wins"], v["losses"]) for k, v in rk3.items()}))

    # link-guest 입력 검증
    r, d = req("POST", "/api/matches/link-guest", {"guest_name": "", "target_user_id": ids["도윤"]}, token=dev_token)
    check("link-guest: guest_name 없음 → 400", r.status_code == 400)
    r, d = req("POST", "/api/matches/link-guest", {"guest_name": "게스트B", "target_user_id": ids["지수"]}, token=tok_ji)
    check("link-guest: 본인(지수2)을 대상으로 지정 → 400", r.status_code == 400, f"{r.status_code} {d}")
    r, d = req("POST", "/api/matches/link-guest", {"guest_name": "게스트B", "target_user_id": 999999}, token=dev_token)
    check("link-guest: 없는 회원 → 404", r.status_code == 404)
    r, d = req("GET", "/api/staff/users", token=dev_token)
    alice_id = next(u["id"] for u in d["users"] if u["name"].lower() == "alice")
    r, d = req("POST", "/api/matches/link-guest", {"guest_name": "게스트B", "target_user_id": alice_id}, token=dev_token)
    check("link-guest: 미승인(pending) 회원에게 연결 → 404 거부", r.status_code == 404)
    r, d = req("POST", "/api/matches/link-guest", {"guest_name": "게스트B", "target_user_id": ids["서연"]})
    check("link-guest: 로그인 없이 요청 → 401", r.status_code == 401)
    r, d = req("POST", "/api/matches/link-guest", {"guest_name": "게스트B", "target_user_id": ids["서연"]}, token=tok_ji)
    check("지수2: 본인 경기 '게스트B' → 서연 연결 200 · linked=1", r.status_code == 200 and d.get("linked") == 1, f"{r.status_code} {d}")
    r, d = req("POST", "/api/matches/link-guest", {"guest_name": "게스트B", "target_user_id": ids["서연"]}, token=tok_ji)
    check("이미 연결된 지인을 다시 연결 → linked=0 (중복 반영 없음)", r.status_code == 200 and d.get("linked") == 0)
    r, d = req("GET", "/api/ranking?type=all", token=dev_token)
    rk4 = {e["name"]: e for e in d["ranking"]}
    check("서연: 게스트B 연결로 패 1회 추가 → 9점", rk4["서연"]["points"] == 9 and rk4["서연"]["losses"] == 3, str(rk4["서연"]))


    # =====================================================================
    print("\n== 10. 프로필 사진(아바타) ==")
    small = small_jpeg_data_url()
    if small is None:
        check("테스트용 JPEG 데이터 준비", False, "small jpeg missing")
    else:
        r, d = req("POST", "/api/me/avatar", {"avatar": small}, token=tok_ji)
        check("아바타 업로드 → 200 has_avatar=true", r.status_code == 200 and d.get("has_avatar") is True and d.get("avatar_url"), f"{r.status_code} {d}")
        av_url = d["avatar_url"]
        r = client.get("/api/" + av_url, headers={"Authorization": "Bearer " + tok_ji})
        check("GET /api/avatar/<id> → 이미지 반환(JPEG 매직)", r.status_code == 200 and r.headers.get("Content-Type") == "image/jpeg" and r.get_data()[:3] == b"\xff\xd8\xff", f"{r.status_code} {r.headers.get('Content-Type')}")
        r = client.get("/api/" + av_url)
        check("로그인 없이 아바타 조회 → 401", r.status_code == 401)
        r, d = req("GET", "/api/ranking?type=all", token=tok_ji)
        me_rk = next(e for e in d["ranking"] if e["name"] == "지수2")
        check("랭킹 항목에 아바타 메타(has_avatar, avatar_url) 반영", me_rk["has_avatar"] is True and me_rk["avatar_url"] == av_url)
        r, d = req("POST", "/api/me/avatar", {"avatar": big_jpeg_data_url()}, token=tok_ji)
        check("80KB 초과 아바타 → 413 거부", r.status_code == 413, f"{r.status_code} {d}")
        bad = "data:image/jpeg;base64," + base64.b64encode(b"not a jpeg at all").decode()
        r, d = req("POST", "/api/me/avatar", {"avatar": bad}, token=tok_ji)
        check("이미지 형식과 내용이 다르면 → 400", r.status_code == 400, f"{r.status_code} {d}")
        r, d = req("POST", "/api/me/avatar", {"avatar": "data:text/html;base64,PGh0bWw+"}, token=tok_ji)
        check("이미지가 아닌 data URL → 400", r.status_code == 400)
        r, d = req("POST", "/api/me/avatar", {"avatar": None}, token=tok_ji)
        check("아바타 삭제(avatar:null) → 200 has_avatar=false", r.status_code == 200 and d.get("has_avatar") is False)
        r = client.get("/api/" + av_url, headers={"Authorization": "Bearer " + tok_ji})
        check("삭제 후 아바타 조회 → 404", r.status_code == 404)

    # =====================================================================
    print("\n== 11. 로그아웃 · 세션 · 부가 확인 ==")
    r, d = login("서연", "19960606")
    tok_seo = d["token"]
    r, d = req("POST", "/api/logout", token=tok_seo)
    check("POST /api/logout → 200", r.status_code == 200)
    r, d = req("GET", "/api/me", token=tok_seo)
    check("로그아웃한 토큰은 무효(authenticated=false)", d.get("authenticated") is False)
    r, d = req("GET", "/api/members", token=tok_ji)
    check("GET /api/members → 승인 회원 이름·id 목록", r.status_code == 200 and any(m["name"] == "현우" for m in d["members"]))
    check("members 응답에 개인정보 없음", all(set(m.keys()) == {"id", "name"} for m in d["members"]))
    r, d = req("GET", "/api/load")
    check("GET /api/load → 준비 상태 요약", r.status_code == 200 and d.get("ready") is True and "approved_count" in d)
    r, d = req("GET", "/api/records")
    check("로그인 없이 전적 조회 → 401", r.status_code == 401)
    # 화면 필터/토글 기본값: 복식 우선·기본 선택
    check("UI 필터 순서: 전체 → 복식 → 단식 (복식이 단식보다 앞)", html.find("['all', '전체'], ['doubles', '복식'], ['singles', '단식']") != -1)
    check("UI 기록 입력 토글: 복식(on) → 단식", bool(re.search(r'data-type="doubles" class="on">복식</button>\s*<button[^>]*data-type="singles">단식', html)))
    check("UI 가입 회원 라이브 검색 피커 + '지인으로 직접 입력' 선택지", "function makeMemberSearch" in html and "지인으로 직접 입력" in html and "가입 회원" in html and "memberSuggestions" in html)
    check("UI 경기 목록·관리·운영에 '미가입 지인 연결' 시트 진입", html.count("openGuestLinkSheet") >= 4 and "미가입 지인 연결" in html and "makeGuestTargetSheet" in html)
    check("UI SVG 아이콘 스프라이트(심볼) 정의 존재", all(('id="glyph-' + n + '"') in html for n in ('x', 'chevron-left', 'chevron-right', 'chevron-down', 'plus', 'list', 'chart-bar', 'settings', 'user')))
    check("UI 개발자 기기 바인딩·복구키 화면 요소", all(s in html for s in (
        "dtl_device_key", "X-Device-Key", "device_verification_required", "기기 이전하고 로그인",
        "복구키 재발급", "개발자 기기 이전 복구키", "admin/recovery-key", "admin/rebind-device")))

    # =====================================================================
    print("\n== 11-2. 개발자 기기 바인딩 · 복구키 조회/재발급 · 새 기기 이전 ==")
    # 이 시점 개발자 계정: 이름 '오늘개발', 생년월일 '19900103', 등록 기기 DEV_A
    r, d = req("GET", "/api/admin/recovery-key", token=dev_token)
    check("등록된 개발자 기기: GET /api/admin/recovery-key → 200", r.status_code == 200 and bool(d.get("recovery_key")), f"{r.status_code} {d}")
    key0 = d.get("recovery_key")
    check("복구키 초기값은 환경변수 ADMIN_RECOVERY_KEY", key0 == ENV_RECOVERY_KEY, str(key0))
    r, d = req("GET", "/api/admin/recovery-key", token=staff_token)
    check("★ 운영진(staff)의 복구키 조회 → 403", r.status_code == 403, f"{r.status_code} {d}")
    r, d = req("GET", "/api/admin/recovery-key", token=tok_ji)
    check("★ 선수(player)의 복구키 조회 → 403", r.status_code == 403, f"{r.status_code} {d}")
    r, d = req("POST", "/api/admin/recovery-key/rotate", token=staff_token)
    check("★ 운영진(staff)의 복구키 재발급 → 403", r.status_code == 403)
    r, d = req("POST", "/api/admin/recovery-key/rotate", token=tok_ji)
    check("★ 선수(player)의 복구키 재발급 → 403", r.status_code == 403)
    r, d = req("GET", "/api/admin/recovery-key")
    check("로그인 없이 복구키 조회 → 401", r.status_code == 401)

    r, d = req("POST", "/api/admin/recovery-key/rotate", token=dev_token)
    key1 = d.get("recovery_key") or ""
    check("등록된 개발자 기기: 복구키 재발급 → 200 + DTL-XXXX-XXXX-XXXX 형식의 새 키",
          r.status_code == 200 and bool(re.fullmatch(r"DTL-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}", key1)) and key1 != key0, f"{r.status_code} {key1}")
    r, d = req("GET", "/api/admin/recovery-key", token=dev_token)
    check("재발급 후 조회하면 새 키", d.get("recovery_key") == key1)

    # ★ 다른 기기(DEV_B)에서 정확한 아이디+생년월일로 로그인 → device_verification_required (토큰 없음)
    r, d = login("오늘개발", "19900103", device=DEV_B)
    check("★ 새 기기(DEV_B) 로그인 → 403 device_verification_required · 일반 토큰 미발급",
          r.status_code == 403 and d.get("code") == "device_verification_required" and "token" not in d, f"{r.status_code} {d}")

    # ★ 틀린 복구키로 이전 시도 → 403, 기존 기기 세션은 그대로
    r, d = req("POST", "/api/admin/rebind-device",
               {"name": "오늘개발", "birth_date": "19900103", "recovery_key": "DTL-0000-0000-0000", "device_key": DEV_B},
               headers={"X-Device-Key": DEV_B})
    check("★ 틀린 복구키로 기기 이전 시도 → 403 invalid_recovery_key", r.status_code == 403 and d.get("code") == "invalid_recovery_key", f"{r.status_code} {d}")
    r, d = req("POST", "/api/admin/rebind-device",
               {"name": "오늘개발", "birth_date": "19900103", "recovery_key": key0, "device_key": DEV_B},
               headers={"X-Device-Key": DEV_B})
    check("이전에 재발급으로 폐기된 옛 복구키 → 403", r.status_code == 403)
    r, d = req("GET", "/api/admin/users", token=dev_token)
    check("실패한 이전 시도 후에도 기존 기기 세션 유지 → 200", r.status_code == 200)
    r, d = req("POST", "/api/admin/rebind-device",
               {"name": "오늘개발", "birth_date": "19900104", "recovery_key": key1, "device_key": DEV_B},
               headers={"X-Device-Key": DEV_B})
    check("맞는 복구키라도 생년월일이 틀리면 → 401", r.status_code == 401, f"{r.status_code} {d}")

    # ★ 맞는 복구키(소문자·공백 변형도 허용)로 새 기기 이전
    messy_key = " " + key1.lower().replace("-", " ") + " "
    r, d = req("POST", "/api/admin/rebind-device",
               {"name": "오늘개발", "birth_date": "19900103", "recovery_key": messy_key, "device_key": DEV_B},
               headers={"X-Device-Key": DEV_B})
    check("★ 맞는 복구키로 새 기기 이전 성공 → 200 · 새 세션 토큰 · role developer",
          r.status_code == 200 and bool(d.get("token")) and d.get("user", {}).get("role") == "developer", f"{r.status_code} {d}")
    conn = sqlite3.connect(dtl.db_path())
    bound2 = conn.execute("SELECT admin_device_hash FROM users WHERE id = ?", (dev_id,)).fetchone()[0]
    conn.close()
    check("DB 바인딩이 새 기기(DEV_B) 해시로 교체됨", bound2 == dtl.sha256_hex(DEV_B) and bound2 != dtl.sha256_hex(DEV_A))

    # 구 기기 즉시 차단
    r, d = req("GET", "/api/admin/users", token=dev_token)
    check("★ 구 기기 토큰으로 보호 API → 401/403 (기존 개발자 세션 폐기)", r.status_code in (401, 403), f"{r.status_code} {d}")
    r, d = login("오늘개발", "19900103", device=DEV_A)
    check("★ 구 기기(DEV_A)에서 다시 로그인 → 403 device_verification_required",
          r.status_code == 403 and d.get("code") == "device_verification_required", f"{r.status_code} {d}")

    # 새 기기 정상 동작
    DEFAULT_DEVICE["key"] = DEV_B
    r, d = login("오늘개발", "19900103")
    check("새 기기(DEV_B) 로그인 정상 → 200", r.status_code == 200 and d.get("user", {}).get("role") == "developer")
    dev_token = d.get("token") or ""
    r, d = req("GET", "/api/admin/users", token=dev_token)
    check("새 기기 토큰으로 관리 API 정상 → 200", r.status_code == 200)
    r, d = req("GET", "/api/admin/recovery-key", token=dev_token)
    check("★ 새 기기에서 복구키 조회 → 200 (같은 복구키 유지)", r.status_code == 200 and d.get("recovery_key") == key1, f"{r.status_code} {d}")

    # 토큰만 탈취해 다른 기기 키로 쓰면 차단 (별도 세션으로 확인)
    r, d = login("오늘개발", "19900103")
    stolen_tok = d.get("token") or ""
    r, d = req("GET", "/api/admin/users", token=stolen_tok, headers={"X-Device-Key": DEV_A})
    check("★ 개발자 토큰을 다른 기기 키(DEV_A)로 쓰면 → 401 차단", r.status_code in (401, 403), f"{r.status_code} {d}")
    r, d = req("GET", "/api/admin/users", token=dev_token)
    check("정상 기기(DEV_B) 세션은 계속 유효", r.status_code == 200)

    # 비상용 ADMIN_DEVICE_RESET=1 → 다음 정상 로그인에서 자동 재바인딩
    os.environ["ADMIN_DEVICE_RESET"] = "1"
    r, d = login("오늘개발", "19900103", device=DEV_C)
    os.environ.pop("ADMIN_DEVICE_RESET", None)
    check("ADMIN_DEVICE_RESET=1 이면 새 기기(DEV_C) 로그인 시 자동 재바인딩 → 200",
          r.status_code == 200 and d.get("user", {}).get("role") == "developer", f"{r.status_code} {d}")
    DEFAULT_DEVICE["key"] = DEV_C
    dev_token = d.get("token") or ""
    r, d = req("GET", "/api/me", token=dev_token)
    check("재바인딩된 기기(DEV_C) 세션 정상", r.status_code == 200 and d.get("authenticated") is True)
    r, d = login("오늘개발", "19900103", device=DEV_B)
    check("이전 기기(DEV_B) 로그인 → 403 device_verification_required", r.status_code == 403 and d.get("code") == "device_verification_required")

    # 복구키 자동 생성: settings 값 삭제 + 환경변수 없음 → DTL-XXXX-XXXX-XXXX 자동 생성
    os.environ.pop("ADMIN_RECOVERY_KEY", None)
    conn = sqlite3.connect(dtl.db_path())
    conn.execute("DELETE FROM settings WHERE key = 'recovery_key'")
    conn.commit()
    conn.close()
    r, d = req("GET", "/api/admin/recovery-key", token=dev_token)
    auto_key = d.get("recovery_key") or ""
    check("복구키가 없으면 서버가 DTL-XXXX-XXXX-XXXX 형식으로 자동 생성",
          r.status_code == 200 and bool(re.fullmatch(r"DTL-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}", auto_key)), f"{r.status_code} {auto_key}")
    r, d = req("GET", "/api/admin/recovery-key", token=dev_token)
    check("자동 생성된 복구키는 DB에 저장되어 계속 유지됨", r.status_code == 200 and d.get("recovery_key") == auto_key)

    # =====================================================================
    print("\n== 12. 임시 파일 정리 ===")
    conn = sqlite3.connect(dtl.db_path())
    n_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    conn.close()
    check("테스트 DB 정상 생성(회원 존재)", n_users > 0, str(n_users))


try:
    main()
finally:
    shutil.rmtree(TMP, ignore_errors=True)
    # app.py 임포트 시 __pycache__ 가 생길 수 있음 → 제거
    for root, dirs, files in os.walk(PKG):
        if "__pycache__" in dirs:
            shutil.rmtree(os.path.join(root, "__pycache__"), ignore_errors=True)
            dirs.remove("__pycache__")
    for junk in ("data", "downtheline.db", "downtheline.db-wal", "downtheline.db-shm"):
        p = os.path.join(PKG, junk)
        if os.path.isdir(p):
            shutil.rmtree(p, ignore_errors=True)
        elif os.path.exists(p):
            os.remove(p)

print("\n" + "=" * 60)
print(f"결과: PASS {len(PASS)} · FAIL {len(FAIL)}")
if FAIL:
    for name, detail in FAIL:
        print(f"  ✗ {name} :: {detail}")
    sys.exit(1)
print("모든 테스트 통과 ✅ (임시 DB 삭제 완료)")
