FROM python:3.11-alpine

RUN addgroup -S appgroup && adduser -S app -G appgroup

WORKDIR /app

COPY dev/requirements.txt dev/gbn_receiver_imp.py ./
RUN pip install -r requirements.txt

ARG FLAG="wack{dummy_flag}"
RUN echo $FLAG > flag.txt

RUN chown -R root:root /app
RUN chmod -R 555 /app

user app
EXPOSE 1036
CMD ["python", "gbn_receiver_imp.py"]
