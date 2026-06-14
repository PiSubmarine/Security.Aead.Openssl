# Security.Aead.Openssl

`PiSubmarine.Security.Aead.Openssl` implements `Security.Aead.Api::IProvider`
using OpenSSL AES-256-GCM.

## Responsibility

This module owns:

- OpenSSL EVP lifecycle for AES-256-GCM
- input validation for key, nonce, and ciphertext sizes
- authenticated encryption and decryption
- ciphertext framing where the authentication tag is appended to the encrypted payload

It does not own:

- nonce generation
- key management
- packet framing above ciphertext bytes
