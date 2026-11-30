FROM python:3.12-slim
ARG PIP_INDEX_URL=https://pypi.org/simple
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd -r -u 10001 safereg && mkdir /data && chown safereg /data
USER safereg
ENV SAFEREG_DB=/data/safereg.db
EXPOSE 8080
CMD ["safereg", "serve", "--host", "0.0.0.0", "--port", "8080"]
