"""Shared F/G range protocol limits; units are bytes, throughput targets are decimal."""
SOURCE_MAX=1<<40
SEGMENT_MAX=1<<30
SEGMENT_TARGET_MIN=256<<20
CHUNK_MAX=4<<20
CHECK_BYTES=128<<20
CHECK_SECONDS=2
TARGET_MIN_BPS=250_000_000
TARGET_MAX_BPS=1_000_000_000
OP="resource.stream"
PARENT_OP="range.verify"
INDEX_BUILD="index.build"
INDEX_STATUS="index.status"
INDEX_LOCATE="index.locate"
INDEX_OPS=(INDEX_BUILD,INDEX_STATUS,INDEX_LOCATE)
INDEX_SEGMENT=256<<20
INDEX_STEP=65536
INDEX_WINDOW=INDEX_STEP+7
INDEX_DISK_MAX=2<<30
INDEX_CACHE_KIB=32<<10
INDEX_SCAN_WORKERS_MAX=8
INDEX_SCAN_WORKERS_DEFAULT=4
GF_NATIVE_THRESHOLD=1<<20
GF_ENGINE_DEFAULT="auto"
GF_RING_BUFFERS_MAX=4
GF_RING_BUFFERS_MIN=2
GF_CONSUMER_CHUNK=CHUNK_MAX
GF_CARRY_PREFIX=3
GF_INDEX_SLOTS=8
GF_INDEX_CACHE_PER_SLOT_KIB=INDEX_CACHE_KIB//GF_INDEX_SLOTS
class GFBuffer(bytearray):
    """Internal borrowed receiver block; first GF_CARRY_PREFIX bytes reserved for F."""
    pass
def valid_range(offset,length):
    return (type(offset) is int and type(length) is int and
            0<=offset<=SOURCE_MAX and 0<=length<=SEGMENT_MAX and
            length<=SOURCE_MAX-offset)
def segments(size):
    if type(size) is not int or not 0<=size<=SOURCE_MAX:
        raise ValueError("source exceeds F range ceiling")
    for start in range(0,size,SEGMENT_MAX):
        yield start,min(SEGMENT_MAX,size-start)
