FROM python:3.11-alpine

RUN apk add socat

WORKDIR /app

COPY dev/program.py dev/pubkey.py ./

ARG FLAG="wack{dummy_flag}"
RUN echo "flag = '$FLAG'" > flag.py

EXPOSE 1026
CMD socat TCP-LISTEN:1026,reuseaddr,fork EXEC:"python program.py",stderr
