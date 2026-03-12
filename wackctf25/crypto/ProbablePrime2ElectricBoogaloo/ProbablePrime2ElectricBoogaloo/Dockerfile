FROM ubuntu:22.04

RUN apt-get update

RUN useradd -d /home/ctf/ -m -p ctf -s /bin/bash ctf
RUN echo "ctf:ctf" | chpasswd

WORKDIR /home/ctf

ARG FLAG="wack{dummy}"
RUN echo "$FLAG" > flag.txt
RUN chmod 644 flag.txt

COPY ProbablePrime2ElectricBoogaloo/probableprime2electricboogaloo ynetd /home/ctf/
RUN chown -R root:root /home/ctf
RUN chmod 755 /home/ctf ynetd probableprime2electricboogaloo

USER ctf
EXPOSE 8080
CMD ./ynetd -p 8080 ./probableprime2electricboogaloo
