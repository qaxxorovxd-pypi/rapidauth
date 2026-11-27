from __future__ import annotations

from typing import Any, Dict

import httpx

from .base import OAuthProvider


class GitHubOAuth(OAuthProvider):
    name = "github"

    @property
    def authorization_url(self) -> str:
        return "https://github.com/login/oauth/authorize"

    @property
    def token_url(self) -> str:
        return "https://github.com/login/oauth/access_token"

    @property
    def scope(self) -> str:
        return "read:user user:email"

    async def get_user_info(self, access_token: str) -> Dict[str, Any]:
        headers = {
            "Authorization": f"token {access_token}",
            "Accept": "application/vnd.github.v3+json",
        }
        async with httpx.AsyncClient() as client:
            user_resp = await client.get("https://api.github.com/user", headers=headers)
            user_resp.raise_for_status()
            user_data = user_resp.json()

            # The public profile alone does not establish email ownership.
            emails_resp = await client.get("https://api.github.com/user/emails", headers=headers)
            emails_resp.raise_for_status()
            primary = next((e for e in emails_resp.json()
                            if e.get("primary") and e.get("verified") is True), None)
            email = primary["email"] if primary else None

        return {
            "provider_id": str(user_data.get("id")),
            "email": email,
            "username": user_data.get("login"),
            "name": user_data.get("name"),
            "picture": user_data.get("avatar_url"),
            "email_verified": primary is not None,
        }
