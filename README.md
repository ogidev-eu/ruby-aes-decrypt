# aes-decrypt

Shared Go package for decrypting `--`-delimited base64 AES-GCM credential strings (`ciphertext--iv--tag`).

## Setup for Private Repos

Configure Go so private module paths bypass the public proxy and checksum database:

```bash
go env -w GOPRIVATE=[github.com/ogidev-eu/](https://github.com/gidev-eu/)*