import socket ,pickle, binascii, atexit, sys, os
from typing import Tuple
from timeout_decorator import timeout
import logging

logging.basicConfig(format='\r[%(levelname)s: line %(lineno)d] %(message)s', level=logging.INFO)
logger = logging.getLogger(__name__)
gbn_receiver = None


def shutdown_handeler():
    logger.info("Shuting down")
    if gbn_receiver is None:
        return
    gbn_receiver.sock.close()


# Packet class
class Packet:
    def __init__(self, seq_num: int, data: str, checksum: int, fin=0) -> None:
        self.seq_num = seq_num
        self.data = data
        self.checksum = checksum
        self.fin = fin

# Connection class
class Conection:
    def __init__(self, reciver, sender_info) -> None:
        self.expectedseqnum = 0
        self.finrec = False
        self.finsendt = 0
        self.timeouts = 0
        self.sender_ip = sender_info[0]
        self.sender_port = sender_info[1]
        self.reciver = reciver
        self.received_data =  ""
        ACK = 'ACK'
        checksum = self.compute_checksum(-1, ACK)
        sndpkt = self.make_pkt(-1, ACK, checksum)



    def udt_send(self, pkt: Packet) -> None:
        logger.info('send ACK%d', pkt.seq_num)
        # serialize packet (necessary for sending packet object over socket)
        sndpkt = pickle.dumps(pkt)
        # Send packet (ACK) to the sender
        self.reciver.sock.sendto(sndpkt, (self.sender_ip, self.sender_port))

    def make_pkt(self, seqnum: int, ACK: str, checksum: int, fin:int=0) -> Packet:
        # Create packet
        pkt = Packet(seqnum, ACK, checksum, fin=fin)
        # Return packet
        return pkt

    def notcorrupt(self, recvpkt: Packet) -> bool:
        # Check if packet is corrupt
        checksum = self.compute_checksum(recvpkt.seq_num, recvpkt.data)
        return checksum == recvpkt.checksum

    def extract(self, rcvpkt: Packet) -> str:
        return rcvpkt.data

    def hasseqnum(self, rcvpkt: Packet, expectedseqnum: int) -> bool:
        # Check if packet has expected sequence number
        return rcvpkt.seq_num == expectedseqnum

    def compute_checksum(self, seqnum: int, data: str) -> int:
        # Compute checksum
        checksum = binascii.crc32((str(seqnum) + data).encode())
        return checksum
    
    def handle_recived(self, packet):
        ACK = 'ACK'
        self.timeouts = 0
        if self.notcorrupt(packet) and self.hasseqnum(packet, self.expectedseqnum):
            # Extract data using extract()
            data = self.extract(packet)
            if packet.fin == 1 and not self.finrec:
                logger.info('########## Received fin Packet ##########')
                checksum = self.compute_checksum(self.expectedseqnum, ACK)
                sndpkt = self.make_pkt(self.expectedseqnum, ACK, checksum)
                self.finrec = True
                self.udt_send(sndpkt)
                self.expectedseqnum += 1
                return False

            elif self.finrec:
                # End of transmission
                logger.info('########## Received finack Packet ##########')
                self.reciver.write(self.received_data)
                return True
                

            self.received_data += data

            checksum = self.compute_checksum(self.expectedseqnum, ACK)

            # make ACK packet using make_pkt()
            sndpkt = self.make_pkt(self.expectedseqnum, ACK, checksum)
            # send ACK packet using udt_send()
            self.udt_send(sndpkt)
            # Increment expected sequence number
            self.expectedseqnum += 1
            return False

        else:
            # Send sndpkt using udt_send()
            checksum = self.compute_checksum(self.expectedseqnum, ACK)
            sndpkt = self.make_pkt(-1, ACK, checksum)
            self.udt_send(sndpkt)
            return False

    def handle_no_reply(self):
        ACK = 'ACK'
        self.timeouts += 1
        if self.finrec and self.finsendt < 5 :
            logger.info('########## Sending fin ##########')
            checksum = self.compute_checksum(self.expectedseqnum, ACK)
            sndpkt = self.make_pkt(self.expectedseqnum, ACK, checksum, fin=1)
            self.udt_send(sndpkt)
            self.finsendt += 1
            return False
        if self.timeouts > 10:
            logger.info('########## Timeout ##########')
            self.reciver.write(self.received_data)
            return True



# GBN receiver class
class GBN_Receiver:
    def __init__(self, receiver_ip: str, receiver_port: int, window_size: int, timeout: float, receive_buffer_size: int) -> None:
        self.receiver_ip = receiver_ip
        self.receiver_port = receiver_port
        self.window_size = window_size
        self.timeout = timeout
        self.receive_buffer_size = receive_buffer_size
        self.connections = {}

        # Create a UDP socket
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        # bind the socket to the receiver's IP and port
        self.sock.bind((self.receiver_ip, self.receiver_port))

        # Set the socket timeout
        self.sock.settimeout(self.timeout)

    @timeout(0.1, use_signals=False)
    def loads(self, p):
        return pickle.loads(p)

    def rdt_rcv(self) -> Tuple | None:
        # Receive packet from the sender
        rcvpkt, addr = self.sock.recvfrom(self.receive_buffer_size)
        logger.info("Packet recievd")
        try:
            rcvpkt = self.loads(rcvpkt)
        except Exception as e:
            logger.error(e)
            return None
        if not (
            hasattr(rcvpkt, "fin") 
            and hasattr(rcvpkt, "seq_num") 
            and hasattr(rcvpkt, "data") 
            and hasattr(rcvpkt, "checksum")
        ):
            logger.error("rcv malformed packet")
            return None
        logger.info('rcv pkt%d', rcvpkt.seq_num)
        return (rcvpkt, addr)

    def write(self, data):
        logger.info(data)


    def run(self) -> None:
        logger.info('############## Receiving data ##############')

        # Initialize variables
        # Start with 0 to be compatible with python (0 based indexing)
        while True:
            try:
                try:
                    # Receive packet using rdt_rcv()
                    rcvpkt = self.rdt_rcv()
                    if rcvpkt is None:
                        continue
                    if rcvpkt[1] not in self.connections:
                        self.connections[rcvpkt[1]] = Conection(self, rcvpkt[1])
                    if self.connections[rcvpkt[1]].handle_recived(rcvpkt[0]):
                        self.connections.pop(rcvpkt[1])

                # Timeout
                except socket.timeout:
                    rm = []
                    for i in self.connections:
                        if self.connections[i].handle_no_reply():
                            rm.append(i)
                    for i in rm:
                        self.connections.pop(i)
            except Exception as e:
                logger.error(e)
                if isinstance(e, KeyboardInterrupt):
                    sys.exit()
                        

if __name__ == '__main__':

    # Constants
    atexit.register(shutdown_handeler)
    RECEIVER_IP = "0.0.0.0"
    RECEIVER_PORT = 1036
    WINDOW_SIZE = 5
    TIMEOUT = 1.0
    RECEIVE_BUFFER_SIZE = 1024

    # Create GBN receiver
    gbn_receiver = GBN_Receiver(RECEIVER_IP, RECEIVER_PORT, WINDOW_SIZE, TIMEOUT, RECEIVE_BUFFER_SIZE) # , Use higher timeout value than the sender

    # Run GBN receiver
    gbn_receiver.run()
