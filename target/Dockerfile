FROM python:3.12-alpine

RUN apk add --no-cache tcpdump
WORKDIR /app
COPY server.py /app/server.py

EXPOSE 2323
CMD ["python", "-u", "/app/server.py"]
