FROM python:3.12-slim
WORKDIR /app
COPY contract.py dependencies.py fleet.py policy.py service.py server.py dashboard.html ./
RUN mkdir /state && chown 10001:10001 /state
ENV PORT=8080 STATE_FILE=/state/exposure.sqlite3 PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
EXPOSE 8080
CMD ["python", "-u", "server.py"]
