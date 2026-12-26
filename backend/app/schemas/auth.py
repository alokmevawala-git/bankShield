from pydantic import BaseModel, ConfigDict, Field
from typing import Literal

class LoginRequest(BaseModel):
    username: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str
    role: str
    username: str

class MfaRequired(BaseModel):
    mfa: Literal["setup", "code"]
    mfa_token: str

class MfaToken(BaseModel):
    mfa_token: str

class MfaCode(MfaToken):
    code: str = Field(pattern=r"^[0-9]{6}$")

class MfaSetup(BaseModel):
    secret: str  # to type into the app by hand
    uri: str

class UserOut(BaseModel):
    id: int
    username: str
    email: str
    role: str
    is_active: bool

    model_config = ConfigDict(from_attributes=True)

