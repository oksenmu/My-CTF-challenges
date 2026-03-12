FROM python:3.11-alpine

RUN apk add socat
RUN pip install pycryptodome

WORKDIR /app

ARG FLAG="wack{dummy_flag_not_the_real_one_just_for_testing}"
ENV FLAG=${FLAG}
COPY RSApadding/RSApadding.py ./

EXPOSE 8080
CMD socat TCP-LISTEN:8080,reuseaddr,fork EXEC:"python RSApadding.py",stderr
