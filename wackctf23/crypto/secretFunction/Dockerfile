FROM python:3.11-alpine

RUN apk add socat
RUN pip install pycryptodome

WORKDIR /app

ARG FLAG="wack{dummy_flag_not_the_real_one_just_for_testing}"
COPY dev/secret.py dev/task.py ./
RUN echo "flag = b\"$FLAG\"" >> secret.py

EXPOSE 1025
CMD socat TCP-LISTEN:1025,reuseaddr,fork EXEC:"python task.py",stderr
