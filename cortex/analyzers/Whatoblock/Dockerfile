FROM python:3-slim
WORKDIR /worker
COPY requirements.txt Whatoblock/
RUN pip install --no-cache-dir -r Whatoblock/requirements.txt
COPY . Whatoblock/
ENTRYPOINT ["python", "Whatoblock/whatoblock_analyzer.py"]
