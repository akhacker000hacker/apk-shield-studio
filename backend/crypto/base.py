from __future__ import annotations

import secrets
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import BinaryIO


@dataclass(frozen=True)
class CipherResult:
    algorithm_id: str
    input_size: int
    output_size: int
    input_sha256: str
    output_sha256: str
    chunk_size: int


class DexCipher(ABC):
    """Modular interface for streaming DEX payload transformers."""

    algorithm_id: str
    display_name: str
    security_classification: str
    security_notice: str
    is_cryptographically_strong: bool

    def generate_key(self, key_length: int = 32) -> bytes:
        if key_length <= 0:
            raise ValueError("Key length must be greater than zero.")
        return secrets.token_bytes(key_length)

    @abstractmethod
    def encrypt_stream(
        self,
        src: BinaryIO,
        dst: BinaryIO,
        key: bytes,
        chunk_size: int = 65536,
    ) -> CipherResult:
        """Transform plaintext DEX stream into protected payload stream."""

    @abstractmethod
    def decrypt_stream(
        self,
        src: BinaryIO,
        dst: BinaryIO,
        key: bytes,
        chunk_size: int = 65536,
    ) -> CipherResult:
        """Restore protected payload stream back into plaintext DEX stream."""


_REGISTRY: dict[str, DexCipher] = {}


def register_cipher(cipher: DexCipher) -> None:
    _REGISTRY[cipher.algorithm_id] = cipher


def get_cipher(algorithm_id: str) -> DexCipher:
    cipher = _REGISTRY.get(algorithm_id)
    if cipher is None:
        raise ValueError(f"Unsupported cipher algorithm: {algorithm_id}")
    return cipher


def list_ciphers() -> list[dict[str, object]]:
    return [
        {
            "algorithm_id": c.algorithm_id,
            "display_name": c.display_name,
            "security_classification": c.security_classification,
            "security_notice": c.security_notice,
            "is_cryptographically_strong": c.is_cryptographically_strong,
        }
        for c in _REGISTRY.values()
    ]
