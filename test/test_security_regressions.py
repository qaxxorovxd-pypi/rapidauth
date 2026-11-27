"""Regression coverage for the fourteen authentication review findings."""
from __future__ import annotations

import asyncio
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient
from rapidauth import RapidAuth, login_required, permission_required, role_required
from rapidauth.exceptions import AuthException
from rapidauth.jwt import InMemoryTokenStore, SQLiteTokenStore
from rapidauth.router.auth import _build_verify_url
from rapidauth.utils.helpers import hash_token

SECRET = 'review-regression-secret-at-least-32-characters'
PASSWORD = 'Password123!'
SOCIAL = {'google': {'client_id': 'test', 'client_secret': 'test',
                     'redirect_uri': 'http://testserver/auth/google/callback'}}


class MemoryAdapter:
    """Yield on reads/writes so concurrent callers expose check/delete races."""
    def __init__(self):
        self.users = []

    async def get_by_field(self, field, value, **kw):
        await asyncio.sleep(0)
        return next((u for u in self.users if str(getattr(u, field, None)) == str(value)), None)

    async def get_by_id(self, value, **kw):
        return await self.get_by_field('id', value)

    async def create(self, data, **kw):
        user = SimpleNamespace(id=len(self.users) + 1, roles=[], permissions=[], **data)
        self.users.append(user)
        return user

    async def update(self, user, data, **kw):
        await asyncio.sleep(0)
        for key, value in data.items():
            setattr(user, key, value)
        return user


def setup(**kwargs):
    kwargs.setdefault('password_hasher', 'argon2')
    auth = RapidAuth(user_model=type('User', (), {}), jwt_secret=SECRET, **kwargs)
    auth.manager._db = MemoryAdapter()
    app = FastAPI()
    app.include_router(auth.router)

    @app.get('/private')
    async def private(user=Depends(auth.get_current_user())):
        return {'id': user.id}

    @app.get('/state')
    async def state(request: Request):
        return {'authenticated': request.state.user.is_authenticated}

    auth.add_middleware(app)
    return auth, app


def register(client, password=PASSWORD):
    return client.post('/auth/register', json={
        'username': 'alice', 'email': 'alice@example.com', 'password': password})


def login(client, password=PASSWORD):
    return client.post('/auth/login', json={'username': 'alice', 'password': password})


def bearer(pair):
    return {'Authorization': 'Bearer ' + pair['access_token']}


def mock_provider(auth, verified=True, email='alice@example.com'):
    calls = []

    async def exchange(code):
        calls.append(code)
        return {'access_token': 'provider-token'}

    async def info(token):
        return {'provider_id': 'provider-user-1', 'email': email,
                'email_verified': verified, 'username': 'alice'}

    auth._oauth['google'].exchange_code = exchange
    auth._oauth['google'].get_user_info = info
    return calls


def begin_oauth(client):
    response = client.get('/auth/google/login', follow_redirects=False)
    assert response.status_code == 307
    return parse_qs(urlsplit(response.headers['location']).query)['state'][0]


def callback(client, state):
    return client.get('/auth/google/callback', params={'code': 'test-code', 'state': state})


def test_unverified_registration_has_no_tokens_until_verification():
    auth, app = setup(email_verification_required=True, refresh_token_mode='both')
    with TestClient(app) as client:
        response = register(client)
        assert response.status_code == 201
        assert 'access_token' not in response.json()
        assert 'refresh_token' not in client.cookies
        assert login(client).status_code == 403
        user = auth.manager._db.users[0]
        token = client.portal.call(auth.manager.create_verification_token, user)
        assert client.post('/auth/verify-email', json={'token': token}).status_code == 200
        pair = login(client).json()
        assert client.get('/private', headers=bearer(pair)).status_code == 200


@pytest.mark.parametrize('field', ['is_active', 'is_verified'])
def test_account_policy_applies_to_existing_tokens_and_middleware(field):
    auth, app = setup(email_verification_required=True)
    with TestClient(app) as client:
        register(client)
        user = auth.manager._db.users[0]
        user.is_verified = True
        pair = login(client).json()
        setattr(user, field, False)
        for path in ['/private', '/auth/me']:
            assert client.get(path, headers=bearer(pair)).status_code == 403
        assert client.post('/auth/refresh', json={'refresh_token': pair['refresh_token']}).status_code == 403
        assert client.get('/state', headers=bearer(pair)).json()['authenticated'] is False


@pytest.mark.parametrize('email', ['alice@example.com', None])
def test_oauth_rejects_unverified_or_missing_email(email):
    auth, app = setup(social_auth=SOCIAL)
    mock_provider(auth, verified=False, email=email)
    with TestClient(app) as client:
        register(client)
        assert callback(client, begin_oauth(client)).status_code == 403
        assert len(auth.manager._db.users) == 1


def test_oauth_state_is_bound_single_use_and_required():
    auth, app = setup(social_auth=SOCIAL)
    calls = mock_provider(auth)
    with TestClient(app) as client, TestClient(app) as stranger:
        assert callback(client, '').status_code == 400
        state = begin_oauth(client)
        assert callback(stranger, state).status_code == 400
        assert callback(client, 'wrong-state').status_code == 400
        assert not calls
        assert callback(client, state).status_code == 200
        assert callback(client, state).status_code == 400
        assert len(calls) == 1


def test_oauth_rejects_expired_state():
    auth, app = setup(social_auth=SOCIAL)
    calls = mock_provider(auth)
    with TestClient(app) as client:
        state = begin_oauth(client)
        binding = client.cookies.get('rapidauth_oauth_google')
        client.portal.call(auth._token_store.save, f'oauth:google:{hash_token(state)}',
                           hash_token(binding), datetime.now(timezone.utc) - timedelta(seconds=1))
        assert callback(client, state).status_code == 400
        assert not calls


def test_oauth_rejects_inactive_account():
    auth, app = setup(social_auth=SOCIAL)
    mock_provider(auth)
    with TestClient(app) as client:
        register(client)
        auth.manager._db.users[0].is_active = False
        assert callback(client, begin_oauth(client)).status_code == 403


@pytest.mark.parametrize('flow', ['reset', 'change'])
def test_password_change_invalidates_all_previous_tokens(flow):
    auth, app = setup()
    with TestClient(app) as client:
        first = register(client).json()
        second = login(client).json()
        if flow == 'reset':
            token = client.portal.call(auth.manager.create_reset_token, 'alice@example.com')
            response = client.post('/auth/reset-password/confirm',
                                   json={'token': token, 'new_password': 'NewPassword123!'})
        else:
            response = client.post('/auth/change-password', headers=bearer(first),
                                   json={'old_password': PASSWORD, 'new_password': 'NewPassword123!'})
        assert response.status_code == 200
        for pair in [first, second]:
            assert client.get('/private', headers=bearer(pair)).status_code == 401
            assert client.post('/auth/refresh', json={'refresh_token': pair['refresh_token']}).status_code == 401
        assert login(client, 'NewPassword123!').status_code == 200


@pytest.fixture(params=['memory', 'sqlite'])
def store(request, tmp_path):
    return InMemoryTokenStore() if request.param == 'memory' else SQLiteTokenStore(str(tmp_path / 'tokens.db'))


@pytest.mark.parametrize('purpose', ['refresh', 'reset', 'verify'])
async def test_one_time_tokens_are_consumed_atomically(store, purpose):
    auth, _ = setup(token_store=store)
    user = await auth.create_user('alice', 'alice@example.com', PASSWORD)
    if purpose == 'refresh':
        _, token = await auth.manager.create_token_pair(user)
        action = lambda: auth.manager.refresh_tokens(token)
    elif purpose == 'reset':
        token = await auth.manager.create_reset_token('alice@example.com')
        action = lambda: auth.manager.confirm_reset(token, 'NewPassword123!')
    else:
        token = await auth.manager.create_verification_token(user)
        action = lambda: auth.manager.verify_email_token(token)
    results = await asyncio.gather(action(), action(), return_exceptions=True)
    assert sum(not isinstance(r, Exception) for r in results) == 1
    assert sum(isinstance(r, AuthException) for r in results) == 1


def test_forwarding_header_cannot_reset_login_limit():
    _, app = setup()
    with TestClient(app) as client:
        for _ in range(5):
            assert login(client).status_code == 401
        assert login(client).status_code == 429
        assert client.post('/auth/login', json={'username': 'alice', 'password': PASSWORD},
                           headers={'X-Forwarded-For': '192.0.2.1'}).status_code == 429


async def test_shared_store_handles_revocation_and_email_tokens(tmp_path):
    path = str(tmp_path / 'shared.db')
    first, _ = setup(token_store=SQLiteTokenStore(path))
    second, _ = setup(token_store=SQLiteTokenStore(path))
    second.manager._db = first.manager._db
    user = await first.create_user('alice', 'alice@example.com', PASSWORD)
    access, refresh = await first.manager.create_token_pair(user)
    assert await second.manager.get_current_user(access) is user
    await first.manager.revoke_token(access)
    with pytest.raises(AuthException):
        await second.manager.get_current_user(access)
    with pytest.raises(AuthException):
        await second.manager.refresh_tokens(refresh)
    verification = await first.manager.create_verification_token(user)
    assert await second.manager.verify_email_token(verification) is user
    reset = await first.manager.create_reset_token('alice@example.com')
    assert await second.manager.confirm_reset(reset, 'NewPassword123!') is user


async def test_sqlite_store_survives_process_restart_and_consumes_once(tmp_path):
    path = str(tmp_path / 'persistent.db')
    store = SQLiteTokenStore(path)
    await store.save('one-time', 'user-1', datetime.now(timezone.utc) + timedelta(minutes=5))
    code = ('import asyncio,sys; from rapidauth.jwt import SQLiteTokenStore; '
            'print(asyncio.run(SQLiteTokenStore(sys.argv[1]).consume("one-time"))["user_id"])')
    result = await asyncio.to_thread(subprocess.run, [sys.executable, '-c', code, path],
                                    capture_output=True, text=True, check=True)
    assert result.stdout.strip() == 'user-1'
    assert await store.consume('one-time') is None


@pytest.mark.parametrize('password', ['a' * 73, '\u00e9' * 37])
def test_bcrypt_rejects_overlong_password_without_server_error(password):
    auth, app = setup(password_hasher='bcrypt')
    with TestClient(app) as client:
        assert register(client, password).status_code == 422
        assert auth.manager._db.users == []
        pair = register(client).json()
        assert client.post('/auth/change-password', headers=bearer(pair),
                           json={'old_password': PASSWORD, 'new_password': password}).status_code == 422
        token = client.portal.call(auth.manager.create_reset_token, 'alice@example.com')
        assert client.post('/auth/reset-password/confirm',
                           json={'token': token, 'new_password': password}).status_code == 422
        assert client.post('/auth/reset-password/confirm',
                           json={'token': token, 'new_password': 'NewPassword123!'}).status_code == 200


def test_argon2_accepts_password_over_72_bytes():
    _, app = setup(password_hasher='argon2')
    with TestClient(app) as client:
        assert register(client, 'a' * 100).status_code == 201
        assert login(client, 'a' * 100).status_code == 200


@pytest.mark.parametrize('domain', [None, 'testserver.local'])
def test_logout_clears_custom_cookie_and_revokes_session(domain):
    _, app = setup(refresh_token_mode='both', cookie={'path': '/auth', 'domain': domain})
    with TestClient(app, base_url='http://testserver.local') as client:
        pair = register(client).json()
        assert 'refresh_token' in client.cookies
        assert client.post('/auth/logout', headers=bearer(pair)).status_code == 200
        assert 'refresh_token' not in client.cookies
        assert client.post('/auth/refresh', json={'refresh_token': pair['refresh_token']}).status_code == 401


def test_decorators_hide_user_parameter_and_enforce_policy():
    auth, app = setup()

    @app.get('/decorated')
    @login_required
    async def decorated(user, request: Request, suffix: str = '!'):
        return {'username': user.username + suffix}

    @app.get('/admin')
    @role_required('admin')
    @permission_required('read')
    def admin(user, request: Request):
        return {'username': user.username}

    assert all(p['name'] != 'user' for p in app.openapi()['paths']['/decorated']['get']['parameters'])
    with TestClient(app) as client:
        assert client.get('/decorated').status_code == 401
        pair = register(client).json()
        assert client.get('/decorated', headers=bearer(pair)).json() == {'username': 'alice!'}
        assert client.get('/decorated?user=intruder', headers=bearer(pair)).status_code == 200
        assert client.get('/admin', headers=bearer(pair)).status_code == 403
        auth.manager._db.users[0].roles = ['admin']
        auth.manager._db.users[0].permissions = ['read']
        assert client.get('/admin', headers=bearer(pair)).status_code == 200


def test_custom_prefix_verification_link_and_existing_query():
    auth, app = setup(router_prefix='/users', email_verification_required=True)
    with TestClient(app) as client:
        user = client.portal.call(auth.create_user, 'alice', 'alice@example.com', PASSWORD)
        token = client.portal.call(auth.manager.create_verification_token, user)
        url = _build_verify_url(auth._settings, token)
        assert urlsplit(url).path == '/users/verify-email'
        assert client.get(url).status_code == 200
    auth._settings.verify_email_url = 'https://example.com/verify?lang=uz#form'
    url = _build_verify_url(auth._settings, 'abc')
    assert parse_qs(urlsplit(url).query) == {'lang': ['uz'], 'token': ['abc']}
    assert urlsplit(url).fragment == 'form'


async def test_rotation_disabled_retains_refresh_but_logout_still_revokes():
    auth, _ = setup(enable_refresh_rotation=False)
    user = await auth.create_user('alice', 'alice@example.com', PASSWORD)
    access, refresh = await auth.manager.create_token_pair(user)
    _, next_refresh = await auth.manager.refresh_tokens(refresh)
    assert next_refresh == refresh
    await auth.manager.revoke_token(access)
    with pytest.raises(AuthException):
        await auth.manager.refresh_tokens(refresh)


async def test_expired_entries_cannot_be_consumed(store):
    await store.save('expired', '1', datetime.now(timezone.utc) - timedelta(seconds=1))
    assert await store.get('expired') is None
    assert await store.consume('expired') is None

@pytest.fixture(params=['async', 'sync'])
def sql_app(request):
    from contextlib import asynccontextmanager
    from sqlalchemy import create_engine
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from test.test_sqlalchemy import Base, User

    counts = {'opened': 0, 'closed': 0}
    if request.param == 'async':
        engine = create_async_engine('sqlite+aiosqlite:///:memory:')
        sessions = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        async def get_db():
            counts['opened'] += 1
            try:
                async with sessions() as session:
                    yield session
            finally:
                counts['closed'] += 1

        @asynccontextmanager
        async def lifespan(app):
            async with engine.begin() as connection:
                await connection.run_sync(Base.metadata.create_all)
            yield
            await engine.dispose()
    else:
        engine = create_engine('sqlite://', poolclass=StaticPool,
                               connect_args={'check_same_thread': False})
        sessions = sessionmaker(engine, expire_on_commit=False)

        def get_db():
            counts['opened'] += 1
            try:
                with sessions() as session:
                    yield session
            finally:
                counts['closed'] += 1

        @asynccontextmanager
        async def lifespan(app):
            Base.metadata.create_all(engine)
            yield
            engine.dispose()

    auth = RapidAuth(user_model=User, jwt_secret=SECRET, get_db=get_db,
                     password_hasher='argon2', social_auth=SOCIAL)
    app = FastAPI(lifespan=lifespan)
    app.include_router(auth.router)
    auth.add_middleware(app)

    @app.get('/state')
    async def state(request: Request):
        return {'authenticated': request.state.user.is_authenticated,
                'username': request.state.user.username}

    @app.get('/private')
    async def private(user=Depends(auth.get_current_user())):
        return {'username': user.username}

    return auth, app, counts


def test_sqlalchemy_oauth_and_middleware_session_lifecycle(sql_app):
    auth, app, counts = sql_app
    mock_provider(auth)
    with TestClient(app) as client:
        response = callback(client, begin_oauth(client))
        assert response.status_code == 200, response.text
        pair = response.json()
        assert client.get('/state', headers=bearer(pair)).json() == {
            'authenticated': True, 'username': 'alice'}
        assert client.get('/private', headers=bearer(pair)).status_code == 200
        assert client.get('/state', headers={'Authorization': 'Bearer invalid'}).json()['authenticated'] is False
        assert callback(client, 'invalid-state').status_code == 400
        assert counts['opened'] > 0
        assert counts['opened'] == counts['closed']


async def test_shared_oauth_state_works_on_second_worker(tmp_path):
    path = str(tmp_path / 'oauth.db')
    first, app1 = setup(token_store=SQLiteTokenStore(path), social_auth=SOCIAL)
    second, app2 = setup(token_store=SQLiteTokenStore(path), social_auth=SOCIAL)
    mock_provider(second)
    with TestClient(app1) as client1, TestClient(app2) as client2:
        state = begin_oauth(client1)
        client2.cookies.update(client1.cookies)
        assert callback(client2, state).status_code == 200
        assert callback(client1, state).status_code == 400


@pytest.mark.parametrize('verified', [True, False])
async def test_github_requires_verified_primary_email(monkeypatch, verified):
    import httpx
    from rapidauth.oauth.github import GitHubOAuth
    original = httpx.AsyncClient

    def handler(request):
        if request.url.path == '/user':
            return httpx.Response(200, json={'id': 1, 'login': 'alice', 'email': 'public@example.com'})
        assert request.url.path == '/user/emails'
        return httpx.Response(200, json=[{'email': 'alice@example.com', 'primary': True, 'verified': verified}])

    monkeypatch.setattr(httpx, 'AsyncClient', lambda: original(transport=httpx.MockTransport(handler)))
    info = await GitHubOAuth('id', 'secret', 'http://example.com/callback').get_user_info('token')
    assert info['email_verified'] is verified
    assert info['email'] == ('alice@example.com' if verified else None)


def test_middleware_does_not_hide_database_failures():
    auth, app = setup()
    with TestClient(app) as client:
        pair = register(client).json()

        async def broken(*args, **kw):
            raise RuntimeError('database unavailable')

        auth.manager._db.get_by_id = broken
        with pytest.raises(RuntimeError, match='database unavailable'):
            client.get('/state', headers=bearer(pair))


async def test_revoke_all_invalidates_sessions_from_every_worker(tmp_path):
    path = str(tmp_path / 'revoke-all.db')
    first, _ = setup(token_store=SQLiteTokenStore(path))
    second, _ = setup(token_store=SQLiteTokenStore(path))
    second.manager._db = first.manager._db
    user = await first.create_user('alice', 'alice@example.com', PASSWORD)
    a1, r1 = await first.manager.create_token_pair(user)
    a2, r2 = await second.manager.create_token_pair(user)
    await first.manager.revoke_all_tokens(user)
    for access, refresh in [(a1, r1), (a2, r2)]:
        with pytest.raises(AuthException):
            await second.manager.get_current_user(access)
        with pytest.raises(AuthException):
            await second.manager.refresh_tokens(refresh)


async def test_logout_cannot_be_undone_by_inflight_rotation():
    auth, _ = setup()
    user = await auth.create_user('alice', 'alice@example.com', PASSWORD)
    access, refresh = await auth.manager.create_token_pair(user)
    original = auth.manager.create_token_pair
    ready, release = asyncio.Event(), asyncio.Event()

    async def delayed(user, **kwargs):
        ready.set()
        await release.wait()
        return await original(user, **kwargs)

    auth.manager.create_token_pair = delayed
    pending = asyncio.create_task(auth.manager.refresh_tokens(refresh))
    await ready.wait()
    await auth.manager.revoke_token(access)
    release.set()
    new_access, new_refresh = await pending
    with pytest.raises(AuthException):
        await auth.manager.get_current_user(new_access)
    with pytest.raises(AuthException):
        await auth.manager.refresh_tokens(new_refresh)
