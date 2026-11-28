"""Current-identity endpoint used by the dashboard for navigation.

The response only *describes* the caller's role and permissions so the UI can
hide pages the caller cannot use. Every API route still enforces its own role
requirement; hiding a page in the UI is not an access control.
"""

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict

from ..core.auth import ROLE_PERMISSIONS, AuthenticatedUser, UserRole, require_roles

router = APIRouter(prefix="/api/v1", tags=["Identity"])


class MeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    uid: str
    role: UserRole
    email: str | None = None
    email_verified: bool
    auth_mode: str
    permissions: list[str]


@router.get("/me", response_model=MeResponse)
def get_me(
    user: AuthenticatedUser = Depends(require_roles(UserRole.ADMIN, UserRole.REVIEWER, UserRole.VIEWER)),
) -> MeResponse:
    return MeResponse(
        uid=user.uid,
        role=user.role,
        email=user.email,
        email_verified=user.email_verified,
        auth_mode=user.auth_mode,
        permissions=ROLE_PERMISSIONS[user.role],
    )
