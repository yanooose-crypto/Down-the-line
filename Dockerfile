# 다운더라인 PWA — 어디서나 바로 배포 가능한 단일 컨테이너
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    DATA_DIR=/data

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py ./
COPY static ./static

# 영구 볼륨(데이터 보존)이 필요한 경로.
# Render/Railway/Fly.io 에서 디스크(볼륨)를 만들고 여기에 마운트하세요.
#  - Render: Disk mount path = /data
#  - Fly.io: fly volumes create dtl_data --size 1  → [mounts] source="dtl_data" destination="/data"
#  - Railway: Volume mount path = /data
# 볼륨이 없으면 재배포/재시작 때 회원·경기 데이터가 사라집니다.
VOLUME ["/data"]

EXPOSE 8000

# SQLite 파일 하나를 쓰므로 워커는 1개 + 스레드로 처리합니다.
CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:${PORT} --workers 1 --threads 8 --timeout 30 app:app"]
