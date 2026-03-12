FROM python:3.11-alpine

RUN apk add socat
RUN pip install pycryptodome

WORKDIR /app

ARG FLAG="wack{dummy_flag_not_the_real_one_just_for_testing}"
COPY handout/program.py handout/pubkey.py ./

RUN echo "flag = \"$FLAG\"" > flag.py

EXPOSE 1024
CMD socat TCP-LISTEN:1024,reuseaddr,fork EXEC:"python program.py",stderr
