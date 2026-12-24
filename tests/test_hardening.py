import datetime
import io
import os
import subprocess

import pyotp
import pytest

import app as maildt
from security import (
    bounded_int,
    constant_time_equals,
    detect_image_type,
    safe_widget_color,
    safe_widget_url,
    totp_matched_step,
    valid_email,
    widget_field_error,
)

PNG = b'\x89PNG\r\n\x1a\n' + b'\x00' * 32
BASE = 'https://maildt.test'
CSRF = 'test-csrf-token'


@pytest.fixture(autouse=True)
def reset_state():
    maildt.Base.metadata.create_all(maildt.engine)
    session_db = maildt.Session()
    try:
        for model in (maildt.RateLimitEvent, maildt.CustomWidget, maildt.ActiveTestSignal,
                      maildt.MailTest, maildt.EmailProbe):
            session_db.query(model).delete()
        session_db.query(maildt.GlobalCounter).filter_by(counter_name=maildt.SESSION_EPOCH_COUNTER).delete()
        session_db.commit()
    finally:
        session_db.close()
    yield


@pytest.fixture
def client():
    maildt.app.config.update(TESTING=True)
    with maildt.app.test_client() as test_client:
        yield test_client


def set_session(client, authenticated=False):
    with client.session_transaction(base_url=BASE) as current:
        current['_csrf_token'] = CSRF
        if authenticated:
            current['user'] = maildt.CONFIG['ADMIN_USER']
            current['session_version'] = maildt.AUTH_SESSION_VERSION


def test_image_type_detection_accepts_only_raster_magic_bytes():
    assert detect_image_type(PNG) == 'png'
    assert detect_image_type(b'\xff\xd8\xff\xe0rest') == 'jpg'
    assert detect_image_type(b'GIF89a...') == 'gif'
    assert detect_image_type(b'RIFF\x00\x00\x00\x00WEBPVP8 ') == 'webp'
    assert detect_image_type(b'<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>') is None
    assert detect_image_type(b'<html><script>alert(1)</script>') is None


@pytest.mark.parametrize('candidate', [
    'javascript:alert(1)', ' JavaScript:alert(1)', 'data:text/html,<script>', 'vbscript:x',
    '//evil.example', '/relative', 'https://', 'https://ok.example/\nx', '', None,
])
def test_widget_url_rejects_non_http_schemes(candidate):
    assert safe_widget_url(candidate) is None


def test_widget_url_and_color_accept_safe_values():
    assert safe_widget_url('https://example.com/path?q=1') == 'https://example.com/path?q=1'
    assert safe_widget_url('HTTP://example.com') == 'HTTP://example.com'
    assert safe_widget_color('#12abEF', '#000') == '#12abEF'
    assert safe_widget_color('red;background:url(x)', '#000') == '#000'


def test_totp_matched_step_returns_matching_step_only():
    totp = pyotp.TOTP(pyotp.random_base32())
    now = datetime.datetime.now(datetime.UTC)
    step = totp.timecode(now)
    assert totp_matched_step(totp, totp.generate_otp(step - 1), now) == step - 1
    assert totp_matched_step(totp, totp.generate_otp(step - 5), now) is None
    assert totp_matched_step(totp, None, now) is None


def test_csp_uses_per_request_nonce_instead_of_unsafe_inline(client):
    first = client.get('/decode-spam', base_url=BASE)
    second = client.get('/decode-spam', base_url=BASE)
    policy = first.headers['Content-Security-Policy']
    script_src = next(d for d in policy.split(';') if d.strip().startswith('script-src'))
    assert "'unsafe-inline'" not in script_src
    nonce = script_src.split("'nonce-")[1].split("'")[0]
    assert f'nonce="{nonce}"'.encode() in first.data
    assert nonce not in second.headers['Content-Security-Policy']


def test_widget_rejects_javascript_url(client):
    set_session(client, authenticated=True)
    response = client.post('/api/widgets', base_url=BASE, headers={'X-CSRF-Token': CSRF},
                           data={'title': 'x', 'url': 'javascript:alert(document.cookie)'})
    assert response.status_code == 400


def test_widget_upload_rejects_html_and_serves_png_sandboxed(client):
    set_session(client, authenticated=True)
    response = client.post(
        '/api/widgets', base_url=BASE, headers={'X-CSRF-Token': CSRF},
        data={'title': 'x', 'url': 'https://example.com',
              'icon_file': (io.BytesIO(b'<svg onload="alert(1)"/>'), 'icon.svg')},
        content_type='multipart/form-data',
    )
    assert response.status_code == 400
    assert response.get_json()['error'] == 'Icon must be a PNG, JPEG, GIF, WebP or ICO image'

    response = client.post(
        '/api/widgets', base_url=BASE, headers={'X-CSRF-Token': CSRF},
        data={'title': 'x', 'url': 'https://example.com',
              'icon_file': (io.BytesIO(PNG), 'evil.html')},
        content_type='multipart/form-data',
    )
    assert response.status_code == 200
    session_db = maildt.Session()
    try:
        image_path = session_db.get(maildt.CustomWidget, response.get_json()['id']).image_path
    finally:
        session_db.close()
    assert image_path.endswith('.png')

    icon = client.get(image_path, base_url=BASE)
    assert icon.mimetype == 'image/png'
    assert 'sandbox' in icon.headers['Content-Security-Policy']
    assert icon.headers['X-Content-Type-Options'] == 'nosniff'
    icon.close()
    os.remove(os.path.join(maildt.UPLOAD_FOLDER, os.path.basename(image_path)))


def test_private_and_orphan_widget_icons_are_not_public(client, monkeypatch, tmp_path):
    monkeypatch.setattr(maildt, 'UPLOAD_FOLDER', str(tmp_path))
    for name in ('public.png', 'private.png', 'orphan.png'):
        (tmp_path / name).write_bytes(PNG)
    with maildt.Session() as session_db:
        session_db.add_all([
            maildt.CustomWidget(title='Public', url='https://example.com', image_path='/custom_icons/public.png'),
            maildt.CustomWidget(title='Private', url='https://example.com', image_path='/custom_icons/private.png', is_private=True),
        ])
        session_db.commit()
    public = client.get('/custom_icons/public.png', base_url=BASE)
    assert public.status_code == 200 and public.cache_control.no_store
    assert client.get('/custom_icons/private.png', base_url=BASE).status_code == 404
    assert client.get('/custom_icons/orphan.png', base_url=BASE).status_code == 404

    set_session(client, authenticated=True)
    private = client.get('/custom_icons/private.png', base_url=BASE)
    assert private.status_code == 200 and private.cache_control.no_store


def test_legacy_non_image_upload_is_served_as_attachment(client):
    set_session(client, authenticated=True)
    path = os.path.join(maildt.UPLOAD_FOLDER, 'legacy_test.html')
    with open(path, 'wb') as fh:
        fh.write(b'<script>alert(1)</script>')
    try:
        response = client.get('/custom_icons/legacy_test.html', base_url=BASE)
        assert response.mimetype == 'application/octet-stream'
        assert response.headers['Content-Disposition'].startswith('attachment')
        response.close()
    finally:
        os.remove(path)


def add_probes(count, email='alice@example.com'):
    session_db = maildt.Session()
    try:
        for i in range(count):
            session_db.add(maildt.EmailProbe(guid=f'{email}-{i}', recipient_email=email, status='RECEIVED'))
        session_db.commit()
    finally:
        session_db.close()


def test_history_limit_is_clamped(client, monkeypatch):
    monkeypatch.setattr(maildt, 'MAX_HISTORY_LIMIT', 3)
    add_probes(5)
    assert len(client.get('/api/history?limit=1000000', base_url=BASE).get_json()) == 3
    assert len(client.get('/api/history?limit=-5', base_url=BASE).get_json()) == 1


def test_anonymous_history_cannot_filter_by_full_address(client):
    add_probes(2)
    add_probes(1, email='bob@example.org')
    assert client.get('/api/history?recipient=alice@example.com', base_url=BASE).get_json() == []
    masked = maildt.mask_email('alice@example.com')
    rows = client.get(f'/api/history?recipient={masked}', base_url=BASE).get_json()
    assert len(rows) == 2
    assert all(r['recipient'] == masked for r in rows)

    set_session(client, authenticated=True)
    assert len(client.get('/api/history?recipient=alice@example.com', base_url=BASE).get_json()) == 2


def test_mail_tester_ids_are_server_generated_and_session_bound(client, monkeypatch):
    monkeypatch.setattr(maildt, 'record_usage', lambda name: None)
    set_session(client)
    assert client.post('/api/mail-tester/start', base_url=BASE).status_code == 403

    response = client.post('/api/mail-tester/start', base_url=BASE, headers={'X-CSRF-Token': CSRF})
    assert response.status_code == 200
    test_id = response.get_json()['test_id']
    assert len(test_id) >= 20

    endpoint = f'/api/mail-tester/check/{test_id}'
    headers = {'X-CSRF-Token': CSRF}
    assert client.post(endpoint, base_url=BASE, headers=headers).get_json() == {'found': False}
    with maildt.Session() as session_db:
        session_db.add(maildt.MailTest(test_id=test_id, subject='Synthetic test mail'))
        session_db.commit()
    assert client.get(endpoint, base_url=BASE).status_code == 405
    assert client.post(endpoint, base_url=BASE).status_code == 403
    with maildt.app.test_client() as other:
        set_session(other)
        assert other.post(endpoint, base_url=BASE, headers=headers).status_code == 404

    result = client.post(endpoint, base_url=BASE, headers=headers)
    assert result.get_json()['subject'] == 'Synthetic test mail'
    assert result.cache_control.private and result.cache_control.no_store
    assert client.post(endpoint, base_url=BASE, headers=headers).status_code == 404


def test_mail_tester_start_is_rate_limited(client, monkeypatch):
    monkeypatch.setattr(maildt, 'record_usage', lambda name: None)
    set_session(client)
    statuses = [
        client.post('/api/mail-tester/start', base_url=BASE, headers={'X-CSRF-Token': CSRF}).status_code
        for _ in range(6)
    ]
    assert statuses == [200] * 5 + [429]


def test_decoder_failure_hides_stderr_and_anonymous_runs_without_resolution(client, monkeypatch):
    monkeypatch.setattr(maildt, 'record_usage', lambda name: None)
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, stdout='', stderr='Traceback: /srv/app/secret_path.py')

    monkeypatch.setattr(maildt, 'run_decoder', fake_run)
    response = client.post('/api/decode-spam', base_url=BASE, json={'headers': 'X-Test: 1'})
    assert response.status_code == 500
    assert b'secret_path' not in response.data
    assert b'Traceback' not in response.data
    assert '-R' in calls[0] and '-r' not in calls[0]


def test_logout_revokes_a_copied_session_cookie(client):
    set_session(client, authenticated=True)
    thief = maildt.app.test_client()
    set_session(thief, authenticated=True)
    assert thief.get('/settings', base_url=BASE).status_code == 200
    try:
        logout = client.post('/logout', base_url=BASE, data={'csrf_token': CSRF})
        assert logout.status_code == 302
        assert thief.get('/settings', base_url=BASE).status_code == 302
    finally:
        # Other test modules build sessions without an epoch.
        session_db = maildt.Session()
        session_db.query(maildt.GlobalCounter).filter_by(counter_name=maildt.SESSION_EPOCH_COUNTER).delete()
        session_db.commit()
        session_db.close()


def test_login_survives_non_ascii_credentials_and_csrf(client):
    set_session(client)
    bad_token = client.post('/login', base_url=BASE, data={'csrf_token': 'tökén', 'username': 'a', 'password': 'b'})
    assert bad_token.status_code == 403
    response = client.post(
        '/login', base_url=BASE, data={'csrf_token': CSRF, 'username': 'ädmin', 'password': 'pässwörd'}
    )
    assert response.status_code == 200
    assert b'Invalid credentials' in response.data


def test_constant_time_equals_handles_non_ascii():
    assert constant_time_equals('pässwörd', 'pässwörd')
    assert not constant_time_equals('pässwörd', 'password')
    assert not constant_time_equals(None, 'None-ish')


@pytest.mark.parametrize('candidate', [
    None, 5, '', 'no-at-sign', 'a@b', 'two@at@example.com', 'a b@example.com',
    'x@example.com\r\nBcc: victim@example.com', 'a@example.com, b@example.com',
    '<script>@example.com', 'a' * 120 + '@example.com',
])
def test_valid_email_rejects_non_addresses(candidate):
    assert valid_email(candidate) is None


def test_valid_email_and_bounded_int_accept_good_values():
    assert valid_email(' probe+tag@mail.example.com ') == 'probe+tag@mail.example.com'
    assert bounded_int('60', 30, 100) == 60
    for bad in (True, None, 'x', 5, 500, float('inf')):
        assert bounded_int(bad, 30, 100) is None


def test_widget_field_error():
    assert widget_field_error('Docs', 'fa-brands fa-github', 'mini') is None
    assert widget_field_error('x' * 101, 'fa-link', 'small')
    assert widget_field_error('Docs', 'fa-link" onclick="x', 'small')
    assert widget_field_error('Docs', 'fa-link', 'huge')
    assert widget_field_error(None, 'fa-link', 'small')
    assert widget_field_error(' ' * 101 + 'x', 'fa-link', 'small')
    assert widget_field_error('Docs', 'fa-link', [])


@pytest.mark.parametrize('payload', [
    {'email': 'not-an-address'},
    {'email': 'probe@example.com', 'send_interval': 1},
    {'email': 'probe@example.com', 'alert_threshold': 'soon'},
    ['probe@example.com'],
])
def test_recipient_api_rejects_invalid_input(client, payload):
    set_session(client, authenticated=True)
    response = client.post('/api/recipients', base_url=BASE, json=payload, headers={'X-CSRF-Token': CSRF})
    assert response.status_code == 400


def test_widget_api_rejects_oversized_title_and_bad_reorder(client):
    set_session(client, authenticated=True)
    created = client.post('/api/widgets', base_url=BASE, headers={'X-CSRF-Token': CSRF},
                          data={'title': 'x' * 101, 'url': 'https://example.com'})
    assert created.status_code == 400
    reorder = client.post('/api/widgets/reorder', base_url=BASE, headers={'X-CSRF-Token': CSRF},
                          json={'order': ['1; DROP TABLE custom_widgets']})
    assert reorder.status_code == 400


def test_widget_reorder_accepts_the_string_ids_the_page_sends(client):
    set_session(client, authenticated=True)
    ids = [
        client.post('/api/widgets', base_url=BASE, headers={'X-CSRF-Token': CSRF},
                    data={'title': title, 'url': 'https://example.com'}).get_json()['id']
        for title in ('first', 'second')
    ]
    reorder = client.post('/api/widgets/reorder', base_url=BASE, headers={'X-CSRF-Token': CSRF},
                          json={'order': [str(ids[1]), str(ids[0])]})
    assert reorder.status_code == 200
    listed = client.get('/api/widgets', base_url=BASE).get_json()
    assert [w['title'] for w in listed] == ['second', 'first']


def test_login_and_logout_fail_closed_when_the_session_epoch_is_unavailable(client, monkeypatch):
    set_session(client)
    monkeypatch.setattr(maildt, 'current_session_epoch', lambda: None)
    login = client.post('/login', base_url=BASE, data={
        'csrf_token': CSRF, 'username': maildt.CONFIG['ADMIN_USER'], 'password': maildt.CONFIG['ADMIN_PASSWORD'],
    })
    assert login.status_code == 503
    with client.session_transaction(base_url=BASE) as current:
        assert 'user' not in current

    monkeypatch.undo()
    set_session(client, authenticated=True)
    monkeypatch.setattr(maildt, 'revoke_sessions', lambda: False)
    assert client.post('/logout', base_url=BASE, data={'csrf_token': CSRF}).status_code == 503
    assert client.get('/settings', base_url=BASE).status_code == 200


def test_anonymous_stats_polling_is_rate_limited(client, monkeypatch):
    calls = []
    monkeypatch.setattr(maildt, 'check_rate_limit', lambda *a, **k: (calls.append(a) or (False, 7, 0)))
    for path in ('/api/stats', '/api/history'):
        response = client.get(path, base_url=BASE)
        assert response.status_code == 429
        assert response.get_json()['retry_after'] == 7
    set_session(client, authenticated=True)
    assert client.get('/api/history', base_url=BASE).status_code == 200
    assert calls == [('public-stats', 120)] * 2


def test_cleanup_removes_uncollected_mail_tests_after_a_day(client):
    session_db = maildt.Session()
    old = maildt.utc_now() - datetime.timedelta(days=2)
    session_db.add(maildt.MailTest(test_id='old-test-id-0000000', received_at=old, body='private'))
    session_db.add(maildt.MailTest(test_id='new-test-id-0000000', body='fresh'))
    session_db.add(maildt.RateLimitEvent(bucket='login', client_key='203.0.113.9', created_at=old))
    session_db.commit()
    session_db.close()
    maildt.cleanup_old_probes()
    session_db = maildt.Session()
    try:
        assert [t.test_id for t in session_db.query(maildt.MailTest)] == ['new-test-id-0000000']
        assert session_db.query(maildt.RateLimitEvent).count() == 0
    finally:
        session_db.close()
