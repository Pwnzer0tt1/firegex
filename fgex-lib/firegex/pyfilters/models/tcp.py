from firegex.pyfilters.internals.data import DataStreamCtx
from firegex.pyfilters.internals.exceptions import NotReadyToRun

class InternalTCPStream:
    def __init__(self,
        data: bytes,
        is_ipv6: bool,
    ):
        self.__data = bytes(data)
        self.__is_ipv6 = bool(is_ipv6)
        self.__total_stream_size = len(data)
    
    @property
    def data(self) -> bytes:
        """The data of the packets assembled and sorted from TCP"""
        return self.__data
    
    @property
    def is_ipv6(self) -> bool:
        """It's true if the packet is an ipv6 packet, false if it's an ipv4 packet"""
        return self.__is_ipv6
    
    @property
    def total_stream_size(self) -> int:
        """The size of the stream"""
        return self.__total_stream_size
    
    def _push_new_data(self, data: bytes):
        self.__data += data
        self.__total_stream_size += len(data)
    
    @classmethod
    def _fetch_packet(cls, internal_data:DataStreamCtx, is_input:bool=False):
        packet, context = internal_data.current_pkt, internal_data.data_handler_context
        if packet is None or not packet.is_stream or packet.is_input != is_input:
            raise NotReadyToRun()
        given_up = f"{cls.__name__}_carried"
        if context.get(given_up):
            raise NotReadyToRun()
        stream: InternalTCPStream | None = context.get(cls)
        if stream and stream.total_stream_size + len(packet.data) > internal_data.stream_max_size:
            internal_data.stream_is_full(give_up=given_up)
            stream = None
        if stream is None:
            stream = context[cls] = cls(packet.data, packet.is_ipv6)
        else:
            stream._push_new_data(packet.data)
        return stream

class TCPInputStream(InternalTCPStream):
    """
    This datamodel will assemble the TCP input stream from the client sent data.
    The function that use this data model will be handled when:
    - The packet is TCP
    - At least 1 packet has been sent
    - A new client packet has been received
    """

    @classmethod
    def _fetch_packet(cls, internal_data:DataStreamCtx):
        return super()._fetch_packet(internal_data, is_input=True)

TCPClientStream = TCPInputStream

class TCPOutputStream(InternalTCPStream):
    """
    This datamodel will assemble the TCP output stream from the server sent data.
    The function that use this data model will be handled when:
    - The packet is TCP
    - At least 1 packet has been sent
    - A new server packet has been sent
    """
    
    @classmethod
    def _fetch_packet(cls, internal_data:DataStreamCtx):
        return super()._fetch_packet(internal_data, is_input=False)

TCPServerStream = TCPOutputStream
