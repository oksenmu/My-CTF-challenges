FROM python:3.11-alpine

RUN apk add socat
RUN pip install pycryptodome
RUN pip install numpy

WORKDIR /app

ARG FLAG="wack{dummy_flag_not_the_real_one_just_for_testing}"
COPY handout/task.py ./
COPY handout/curve.py ./
COPY handout/curve_parameters.py ./
COPY handout/time_simulator.py ./
RUN echo "FLAG = \"$FLAG\"" > flag.py

EXPOSE 1024
CMD socat TCP-LISTEN:1024,reuseaddr,fork EXEC:"python task.py",stderr
