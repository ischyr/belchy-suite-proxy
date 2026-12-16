# rsa_sign2n (third-party)

Vendored from https://github.com/silentsignal/rsa_sign2n, directory `standalone/`, commit
3f32a1203e7c7ab51339f7e110d5085a6e04df18. Licensed under the GNU GPL v3 (see LICENSE.md).

Belchy does not link or modify this code: it writes these files to its data folder
(`tools/rsa_sign2n/`) and runs `jwt_forgery.py` as a separate program, either in a Python
environment it creates there (`pip install gmpy2 pycryptodome asn1tools`) or in a Docker image
built from the Dockerfile. JWT page ▸ More attacks ▸ "Derive the public key from two tokens".
