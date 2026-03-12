FROM python:3.11-alpine

RUN apk add socat gmp && apk add --virtual .build-deps build-base gmp-dev

RUN pip install pycryptodome fastecdsa

WORKDIR /app

ARG FLAG="wack{dummy_flag_not_the_real_one_just_for_testing}"
ENV FLAG=${FLAG}
COPY SecureAgency/SecureAgency.py ./

EXPOSE 8080
CMD socat TCP-LISTEN:8080,reuseaddr,fork EXEC:"python SecureAgency.py",stderr
