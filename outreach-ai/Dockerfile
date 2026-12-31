FROM python:3.13-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && mkdir /data && chown 10001:10001 /data
COPY app.py hosted.py index.html login.html secure.py security.html signin.html ./
USER 10001:10001
CMD ["gunicorn","--bind","0.0.0.0:8765","--workers","1","--threads","6","--timeout","90","hosted:create_app()"]
