FROM python:3.13-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && mkdir /data && chown 10001:10001 /data
COPY carbon/ ./carbon/
COPY autopilot.py client_requests.py github_alerts.py leads.py delivery.py workspace.html mail-settings.html ai.html ai-panel.html app.py hosted.py index.html login.html secure.py security.html signin.html ./
COPY staff_permissions.py operations.html ./
USER 10001:10001
CMD ["gunicorn","--bind","0.0.0.0:8765","--workers","1","--threads","6","--timeout","90","hosted:create_app()"]
ARG OUTREACH_REVISION=development
ENV OUTREACH_REVISION=${OUTREACH_REVISION}
