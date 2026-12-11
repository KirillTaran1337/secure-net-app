from typing import Literal

from pydantic import BaseModel, Field


class EchoIn(BaseModel):
    msg: str = Field(min_length=1, max_length=4096)


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class LoginIn(Credentials):
    otp: str | None = Field(default=None, max_length=32, description="TOTP-код або код відновлення")


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    mfa: bool


class RefreshIn(BaseModel):
    refresh_token: str = Field(max_length=2048)


class LogoutIn(BaseModel):
    refresh_token: str | None = Field(default=None, max_length=2048)


class OtpIn(BaseModel):
    otp: str = Field(min_length=6, max_length=32)


class MfaDisableIn(BaseModel):
    password: str = Field(max_length=128)
    otp: str = Field(min_length=6, max_length=32)


class RoleIn(BaseModel):
    role: Literal["user", "admin"]
