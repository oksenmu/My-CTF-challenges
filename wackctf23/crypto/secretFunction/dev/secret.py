from Crypto.Hash import TupleHash256

def secret_function(bytes, key):
    h1 = TupleHash256.new(digest_bytes=key+8)
    h1.update(bytes)
    out1 = h1.digest()
    h = TupleHash256.new(digest_bytes=(len(bytes)))
    h.update(out1)
    return h.digest()

flag = b"wack{place_holder}"

