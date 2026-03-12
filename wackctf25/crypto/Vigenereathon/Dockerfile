FROM python:3.11-alpine

RUN apk add socat

WORKDIR /app

ARG FLAG="wack{dummy_flag_not_the_real_one_just_for_testing}"
ENV FLAG=${FLAG}
COPY plaintext.txt Vigenereathon/vigenereathon.py ./

EXPOSE 8080
CMD socat TCP-LISTEN:8080,reuseaddr,fork EXEC:"python vigenereathon.py",stderr
