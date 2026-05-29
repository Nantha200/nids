FROM python:3.11-slim
WORKDIR /app
RUN apt-get update && apt-get install -y \
    gcc g++ curl libpcap-dev \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir fastapi uvicorn numpy pandas scikit-learn scipy pydantic python-multipart aiofiles httpx joblib
COPY . .
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
