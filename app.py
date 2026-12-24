import datetime
import email
import imaplib
import json
import logging
import os
import re
import secrets
import smtplib
import socket
import ssl
import subprocess  # nosec
import sys
import tempfile
import threading
import time
import uuid
from email.header import decode_header
from email.mime.text import MIMEText
from functools import wraps
from html import escape as html_escape
from urllib.parse import quote_plus

import dns.exception
import dns.resolver
import pyotp
import requests
from flask import (
    Flask,
    abort,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from sqlalchemy import Boolean, Column, DateTime, Index, Integer, String, create_engine, desc, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import declarative_base, scoped_session, sessionmaker

from security import (
    WIDGET_ICON_TYPES,
    SMTPDestinationError,
    TrustedProxyMiddleware,
    bounded_int,
    constant_time_equals,
    detect_image_type,
    log_safe,
    mask_email,
    parse_allowed_hosts,
    parse_allowed_ports,
    parse_cidrs,
    probe_receipt_token,
    public_ipv4,
    read_optional_secret,
    read_secret,
    resolve_smtp_destination,
    safe_login_endpoint,
    safe_widget_color,
    safe_widget_url,
    session_version,
    totp_matched_step,
    valid_email,
    valid_probe_receipt,
    widget_field_error,
)
from spam_decoder import decode_spam_headers


def utc_now():
    """Return a naive UTC timestamp for the existing database schema."""
    return datetime.datetime.now(datetime.UTC).replace(tzinfo=None)


# --- Configuration ---
def get_env_var(name, default=None, var_type=str):
    val = os.environ.get(name, default)
    if val is None:
        return None
    if var_type == bool:
        if isinstance(val, bool): return val
        return val.lower() in ('true', 'yes', '1', 't', 'y')
    return var_type(val)

# Ensure data directory exists for persistence
os.makedirs('data', exist_ok=True)

UPLOAD_FOLDER = os.path.join('data-web', 'custom_icons')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Construct default Database URL from components
db_user = get_env_var('DB_USER', 'maildt')
db_host = get_env_var('DB_HOST', 'db')
db_port = get_env_var('DB_PORT', '5432')
db_name = get_env_var('DB_NAME', 'maildt')
database_url = get_env_var('DATABASE_URL')
if database_url:
    default_db_url = database_url
else:
    db_pass = read_secret('DB_PASS', minimum_length=16)
    default_db_url = (
        f"postgresql://{quote_plus(db_user)}:{quote_plus(db_pass)}@"
        f"{db_host}:{db_port}/{quote_plus(db_name)}"
    )

secret_key = read_secret('SECRET_KEY', minimum_length=32)
admin_user = get_env_var('ADMIN_USER')
if not admin_user or len(admin_user) > 128:
    raise RuntimeError('ADMIN_USER is required and must be at most 128 characters')
admin_password = read_secret('ADMIN_PASSWORD', minimum_length=16)
admin_totp_secret = read_optional_secret('ADMIN_TOTP_SECRET')

CONFIG = {
    'DATABASE_URL': default_db_url,
    'SMTP_HOST': get_env_var('SMTP_HOST'),
    'SMTP_PORT': get_env_var('SMTP_PORT', 465, int),
    'SMTP_USER': get_env_var('SMTP_USER'),
    'SMTP_PASS': read_optional_secret('SMTP_PASS'),
    'IMAP_HOST': get_env_var('IMAP_HOST'),
    'IMAP_PORT': get_env_var('IMAP_PORT', 993, int),
    'IMAP_USER': get_env_var('IMAP_USER'),
    'IMAP_PASS': read_optional_secret('IMAP_PASS'),
    # Optional PEM bundle for mail servers signed by a private CA. Certificates
    # and hostnames are verified either way.
    'MAIL_TLS_CA_FILE': get_env_var('MAIL_TLS_CA_FILE'),
    'SEND_INTERVAL': get_env_var('SEND_INTERVAL', 3600, int),
    'CHECK_INTERVAL': get_env_var('CHECK_INTERVAL', 30, int),
    'ALERT_THRESHOLD': get_env_var('ALERT_THRESHOLD', 900, int),
    'DISCORD_WEBHOOK_URL': read_optional_secret('DISCORD_WEBHOOK_URL'),
    'ALERT_MAIL_RECIPIENT': get_env_var('ALERT_MAIL_RECIPIENT'),
    'ADMIN_USER': admin_user,
    'ADMIN_PASSWORD': admin_password,
    'ADMIN_TOTP_SECRET': admin_totp_secret,
    'TRUSTED_PROXY_CIDRS': parse_cidrs(get_env_var('TRUSTED_PROXY_CIDRS')),
    'ENABLE_WHOIS': get_env_var('ENABLE_WHOIS', 'true', bool),
    'WHOIS_URL': get_env_var('WHOIS_URL', 'https://whois.reitetschlaeger.com'),
    'ENABLE_WEBCHECK': get_env_var('ENABLE_WEBCHECK', 'true', bool),
    'WEBCHECK_URL': get_env_var('WEBCHECK_URL', 'https://webcheck-512351112734521.reitetschlaeger.com/'),
    'WEBHOOK_URL': read_optional_secret('WEBHOOK_URL'),
    'WEBHOOK_TIMEOUT': get_env_var('WEBHOOK_TIMEOUT', 10, int),
}
CONFIG['SMTP_DIAGNOSTIC_ALLOWED_HOSTS'] = parse_allowed_hosts(
    get_env_var('SMTP_DIAGNOSTIC_ALLOWED_HOSTS', CONFIG['SMTP_HOST'] or '')
)
CONFIG['SMTP_DIAGNOSTIC_ALLOWED_PORTS'] = parse_allowed_ports(
    get_env_var('SMTP_DIAGNOSTIC_ALLOWED_PORTS', str(CONFIG['SMTP_PORT']))
)
AUTH_SESSION_VERSION = session_version(
    secret_key,
    CONFIG['ADMIN_USER'],
    CONFIG['ADMIN_PASSWORD'],
    CONFIG['ADMIN_TOTP_SECRET'] or '',
)

# --- Setup Logging ---
SERVICE_NAME = os.environ.get('SERVICE_NAME', 'app')
logging.basicConfig(
    level=logging.INFO, 
    format=f'%(asctime)s - {SERVICE_NAME} - [PID:%(process)d] - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# --- Database Setup ---
def get_engine(url, max_retries=5, delay=5):
    # Keep the installed driver when SQLAlchemy changes its PostgreSQL default.
    if url.startswith('postgresql://'):
        url = 'postgresql+psycopg2://' + url[len('postgresql://'):]
    for i in range(max_retries):
        try:
            e = create_engine(url, pool_pre_ping=True, pool_recycle=300)
            # Try to connect to verify
            with e.connect():
                return e
        except Exception as err:
            if i == max_retries - 1:
                raise err
            logger.warning(f"Database connection attempt {i+1} failed. Retrying in {delay}s...")
            time.sleep(delay)

engine = get_engine(CONFIG['DATABASE_URL'])
Session = scoped_session(sessionmaker(bind=engine))
Base = declarative_base()

class EmailProbe(Base):
    __tablename__ = 'email_probes'
    id = Column(Integer, primary_key=True)
    guid = Column(String(50), unique=True, index=True)
    sent_at = Column(DateTime, default=utc_now)
    received_at = Column(DateTime, nullable=True)
    status = Column(String(20), default='PENDING') # PENDING, RECEIVED, MISSING
    alert_sent = Column(Boolean, default=False)
    recipient_email = Column(String(120))
    alert_threshold = Column(Integer, default=900)
    spf_status = Column(String(50))
    dkim_status = Column(String(50))
    dmarc_status = Column(String(50))

    @property
    def latency(self):
        if self.received_at and self.sent_at:
            return (self.received_at - self.sent_at).total_seconds()
        elif self.sent_at:
            return (utc_now() - self.sent_at).total_seconds()
        return 0

class Recipient(Base):
    __tablename__ = 'recipients'
    id = Column(Integer, primary_key=True)
    email = Column(String(120), unique=True, nullable=False)
    active = Column(Boolean, default=True)
    send_interval = Column(Integer, default=3600)
    alert_threshold = Column(Integer, default=900)
    next_send_at = Column(DateTime, default=utc_now)
    email_alerts_enabled = Column(Boolean, default=True)
    discord_alerts_enabled = Column(Boolean, default=True)
    webhook_alerts_enabled = Column(Boolean, default=False)
    webhook_url = Column(String(255), nullable=True)
    alert_active = Column(Boolean, default=False)

class MailTest(Base):
    __tablename__ = 'mail_tests'
    id = Column(Integer, primary_key=True)
    test_id = Column(String(50), unique=True, index=True)
    received_at = Column(DateTime, default=utc_now)
    subject = Column(String(255))
    sender = Column(String(120))
    body = Column(String)
    headers = Column(String)
    spf_status = Column(String(50))
    dkim_status = Column(String(50))
    dmarc_status = Column(String(50))
    spam_report = Column(String) # JSON string

class ToolUsage(Base):
    __tablename__ = 'tool_usage'
    id = Column(Integer, primary_key=True)
    tool_name = Column(String(50), index=True) # mail-tester, smtp-diag, blacklist
    timestamp = Column(DateTime, default=utc_now)
    ip = Column(String(50))

class MetricEvent(Base):
    __tablename__ = 'metric_events'
    id = Column(Integer, primary_key=True)
    event_type = Column(String(20)) # 'sent', 'received', 'mail-tester', 'smtp-diag', 'blacklist'
    timestamp = Column(DateTime, default=utc_now)

class GlobalCounter(Base):
    __tablename__ = 'global_counters'
    id = Column(Integer, primary_key=True)
    counter_name = Column(String(50), unique=True)
    count = Column(Integer, default=0)

class ActiveTestSignal(Base):
    __tablename__ = 'active_test_signals'
    test_id = Column(String(50), primary_key=True)
    created_at = Column(DateTime, default=utc_now)

class RateLimitEvent(Base):
    __tablename__ = 'rate_limit_events'
    __table_args__ = (Index('ix_rate_limit_events_lookup', 'bucket', 'client_key', 'created_at'),)
    id = Column(Integer, primary_key=True)
    bucket = Column(String(30), nullable=False)
    client_key = Column(String(64), nullable=False)
    created_at = Column(DateTime, default=utc_now, nullable=False)

class CustomWidget(Base):
    __tablename__ = 'custom_widgets'
    id = Column(Integer, primary_key=True)
    title = Column(String(100), nullable=False)
    url = Column(String(255), nullable=False)
    icon = Column(String(50), default='fa-link') # FontAwesome class
    image_path = Column(String(255), nullable=True) # Path to uploaded image
    is_private = Column(Boolean, default=False)
    color = Column(String(20), default='#8a2be2')
    size = Column(String(20), default='small') # mini, small, medium, large
    order = Column(Integer, default=0)

# --- Migration Helpers ---
def run_migrations():
    """Simple migration to add columns if they don't exist."""
    # Ensure tables exist first
    Base.metadata.create_all(engine)
    
    session = Session()
    try:
        from sqlalchemy import text
        # Check for global_counters table
        try:
            session.execute(text("SELECT 1 FROM global_counters LIMIT 1"))
        except Exception:
            session.rollback()
            logger.info("Migrating: creating global_counters table")
            Base.metadata.create_all(engine)
        # Check for tool_usage table (manual check since create_all handles new tables)
        try:
            session.execute(text("SELECT 1 FROM tool_usage LIMIT 1"))
        except Exception:
            session.rollback()
            logger.info("Migrating: tool_usage table will be created by metadata.create_all")
            Base.metadata.create_all(engine)
        
        # ... existing migrations ...
        try:
            session.execute(text("SELECT recipient_email FROM email_probes LIMIT 1"))
        except Exception:
            session.rollback()
            logger.info("Migrating: Adding recipient_email to email_probes")
            session.execute(text("ALTER TABLE email_probes ADD COLUMN recipient_email VARCHAR(120)"))
            session.commit()
            
        try:
            session.execute(text("SELECT alert_threshold FROM email_probes LIMIT 1"))
        except Exception:
            session.rollback()
            logger.info("Migrating: Adding alert_threshold to email_probes")
            session.execute(text("ALTER TABLE email_probes ADD COLUMN alert_threshold INTEGER DEFAULT 900"))
            session.commit()

        try:
            session.execute(text("SELECT send_interval FROM recipients LIMIT 1"))
        except Exception:
            session.rollback()
            logger.info("Migrating: Adding new columns to recipients")
            session.execute(text("ALTER TABLE recipients ADD COLUMN send_interval INTEGER DEFAULT 3600"))
            session.execute(text("ALTER TABLE recipients ADD COLUMN alert_threshold INTEGER DEFAULT 900"))
            session.execute(text("ALTER TABLE recipients ADD COLUMN next_send_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP"))
            session.commit()

        try:
            session.execute(text("SELECT email_alerts_enabled FROM recipients LIMIT 1"))
        except Exception:
            session.rollback()
            logger.info("Migrating: Adding granular alert columns to recipients")
            session.execute(text("ALTER TABLE recipients ADD COLUMN email_alerts_enabled BOOLEAN DEFAULT TRUE"))
            session.execute(text("ALTER TABLE recipients ADD COLUMN discord_alerts_enabled BOOLEAN DEFAULT TRUE"))
            session.commit()

        try:
            session.execute(text("SELECT webhook_alerts_enabled FROM recipients LIMIT 1"))
        except Exception:
            session.rollback()
            logger.info("Migrating: Adding webhook_alerts_enabled to recipients")
            session.execute(text("ALTER TABLE recipients ADD COLUMN webhook_alerts_enabled BOOLEAN DEFAULT FALSE"))
            session.commit()

        try:
            session.execute(text("SELECT webhook_url FROM recipients LIMIT 1"))
        except Exception:
            session.rollback()
            logger.info("Migrating: Adding webhook_url to recipients")
            session.execute(text("ALTER TABLE recipients ADD COLUMN webhook_url VARCHAR(255)"))
            session.commit()

        try:
            session.execute(text("SELECT image_path FROM custom_widgets LIMIT 1"))
        except Exception:
            session.rollback()
            logger.info("Migrating: Adding image_path to custom_widgets")
            session.execute(text("ALTER TABLE custom_widgets ADD COLUMN image_path VARCHAR(255)"))
            session.commit()

        try:
            session.execute(text("SELECT is_private FROM custom_widgets LIMIT 1"))
        except Exception:
            session.rollback()
            logger.info("Migrating: Adding is_private to custom_widgets")
            session.execute(text("ALTER TABLE custom_widgets ADD COLUMN is_private BOOLEAN DEFAULT FALSE"))
            session.commit()

        try:
            session.execute(text("SELECT size FROM custom_widgets LIMIT 1"))
        except Exception:
            session.rollback()
            logger.info("Migrating: Adding size to custom_widgets")
            session.execute(text("ALTER TABLE custom_widgets ADD COLUMN size VARCHAR(20) DEFAULT 'small'"))
            session.commit()


        # Alert Active state tracking
        try:
            session.execute(text("SELECT alert_active FROM recipients LIMIT 1"))
        except Exception:
            session.rollback()
            logger.info("Migrating: Adding alert_active to recipients")
            session.execute(text("ALTER TABLE recipients ADD COLUMN alert_active BOOLEAN DEFAULT FALSE"))
            session.commit()

        # Check for active_test_signals table
        try:
            session.execute(text("SELECT 1 FROM active_test_signals LIMIT 1"))
        except Exception:
            session.rollback()
            logger.info("Migrating: creating active_test_signals table")
            Base.metadata.create_all(engine)

    except Exception as e:
        logger.error("Migration failed (%s)", type(e).__name__)
        session.rollback()
    finally:
        session.close()

def reset_alert_states():
    """Resets alert_active state for all recipients on startup."""
    session_db = Session()
    try:
        updated = session_db.query(Recipient).update({Recipient.alert_active: False})
        session_db.commit()
        if updated > 0:
            logger.info(f"Startup: Reset alert state for {updated} recipients.")
    except Exception as e:
        logger.error("Failed to reset alert states (%s)", type(e).__name__)
        session_db.rollback()
    finally:
        session_db.close()

def record_usage(tool_name):
    """Records a tool usage event in the database."""
    session_db = Session()
    try:
        # 1. Update Lifetime Total
        counter = session_db.query(GlobalCounter).filter_by(counter_name=tool_name).first()
        if not counter:
            counter = GlobalCounter(counter_name=tool_name, count=1)
            session_db.add(counter)
        else:
            counter.count += 1

        # 2. Record Time-stamped Event
        event = MetricEvent(event_type=tool_name)
        session_db.add(event)
        
        session_db.commit()
    except Exception as e:
        logger.error("Failed to record usage for %s (%s)", tool_name, type(e).__name__)
        session_db.rollback()
    finally:
        session_db.close()

def increment_counter(name, session_provided=None):
    """Increments a persistent global counter and records a metric event."""
    session_db = session_provided or Session()
    try:
        # 1. Update Lifetime Total
        counter = session_db.query(GlobalCounter).filter_by(counter_name=name).first()
        if not counter:
            counter = GlobalCounter(counter_name=name, count=1)
            session_db.add(counter)
        else:
            counter.count += 1
        
        # 2. Record Time-stamped Event
        event_map = {'mail_sent': 'sent', 'mail_received': 'received'}
        event_type = event_map.get(name, name)
        event = MetricEvent(event_type=event_type)
        session_db.add(event)

        if not session_provided:
            session_db.commit()
    except Exception as e:
        logger.error("Failed to increment counter %s (%s)", name, type(e).__name__)
        if not session_provided:
            session_db.rollback()
    finally:
        if not session_provided:
            session_db.close()

# --- Mail Logic ---

def mail_tls_context():
    """Verifying TLS context for every credential-bearing mail connection."""
    context = ssl.create_default_context(cafile=CONFIG['MAIL_TLS_CA_FILE'] or None)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context

def connect_smtp(timeout=30):
    """Open an SMTP connection to the configured server over verified TLS."""
    if CONFIG['SMTP_PORT'] == 465:
        return smtplib.SMTP_SSL(CONFIG['SMTP_HOST'], CONFIG['SMTP_PORT'], timeout=timeout, context=mail_tls_context())
    server = smtplib.SMTP(CONFIG['SMTP_HOST'], CONFIG['SMTP_PORT'], timeout=timeout)
    try:
        server.starttls(context=mail_tls_context())
    except Exception:
        server.close()
        raise
    return server

def connect_imap(timeout=30):
    """Open an IMAP connection to the configured server over verified TLS."""
    return imaplib.IMAP4_SSL(CONFIG['IMAP_HOST'], CONFIG['IMAP_PORT'], ssl_context=mail_tls_context(), timeout=timeout)

def send_probe_email():
    """Generates a GUID and sends a probe email to recipients due for a check."""
    if not CONFIG['SMTP_HOST']:
        logger.warning("SMTP not configured. Skipping send.")
        return

    session = Session()
    try:
        # Get active recipients due for sending
        now = utc_now()
        recipients = session.query(Recipient).filter(
            Recipient.active == True,
            Recipient.next_send_at <= now
        ).all()
        
        if not recipients:
            logger.info("No recipients due for probe sending.")
            return # Nothing to do

        server = connect_smtp()

        with server:
            server.login(CONFIG['SMTP_USER'], CONFIG['SMTP_PASS'])

            for recipient in recipients:
                probe_guid = str(uuid.uuid4())
                # The GUID is public (dashboard APIs); the receipt token is not.
                subject = f"MAILDT-PROBE: {probe_guid} {probe_receipt_token(secret_key, probe_guid)}"
                
                html_body = f"""
                <!DOCTYPE html>
                <html>
                <head>
                    <style>
                        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background-color: #f8f9fa; padding: 20px; color: #333; }}
                        .container {{ max-width: 600px; margin: 0 auto; background: white; padding: 0; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); overflow: hidden; }}
                        .header {{ background: linear-gradient(135deg, #4e73df 0%, #224abe 100%); padding: 20px; text-align: center; color: white; }}
                        .header h1 {{ margin: 0; font-size: 24px; display: flex; align-items: center; justify-content: center; }}
                        .content {{ padding: 30px; }}
                        .metric {{ display: flex; justify-content: space-between; padding: 12px 0; border-bottom: 1px solid #eee; }}
                        .label {{ font-weight: 600; color: #666; }}
                        .value {{ font-family: monospace; color: #0d6efd; font-size: 14px; }}
                        .footer {{ background: #f8f9fa; padding: 15px; text-align: center; font-size: 12px; color: #888; border-top: 1px solid #eee; }}
                    </style>
                </head>
                <body>
                    <div class="container">
                        <div class="header">
                            <h1>
                                <!-- Simple SVG Icon embedded directly for email compatibility -->
                                <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="margin-right: 10px; color: white;">
                                    <path d="M22 2L11 13"></path>
                                    <path d="M22 2L15 22L11 13L2 9L22 2Z"></path>
                                </svg>
                                MailDT Monitor
                            </h1>
                        </div>
                        <div class="content">
                            <p style="margin-top: 0;">This is an automated monitoring probe to verify delivery latency and reliability.</p>
                            
                            <div class="metric" style="margin-top: 20px;">
                                <span class="label">GUID</span>
                                <span class="value">{probe_guid}</span>
                            </div>
                            <div class="metric">
                                <span class="label">Sent At</span>
                                <span class="value">{utc_now().strftime('%Y-%m-%d %H:%M:%S')} UTC</span>
                            </div>
                        </div>
                        
                        <div class="footer">
                            Generated by MailDT System &bull; Do not reply
                        </div>
                    </div>
                </body>
                </html>
                """

                msg = MIMEText(html_body, 'html')
                msg['Subject'] = subject
                msg['From'] = CONFIG['SMTP_USER']
                msg['To'] = recipient.email

                try:
                    server.sendmail(CONFIG['SMTP_USER'], [recipient.email], msg.as_string())
                    
                    # Record successful send in DB
                    probe = EmailProbe(
                        guid=probe_guid, 
                        status='PENDING', 
                        recipient_email=recipient.email,
                        alert_threshold=recipient.alert_threshold
                    )
                    session.add(probe)
                    
                    if recipient.alert_active:
                        last_probe = session.query(EmailProbe).filter_by(recipient_email=recipient.email).order_by(desc(EmailProbe.sent_at)).offset(1).first()
                        if last_probe and last_probe.status == 'SEND_ERROR':
                            msg_rec = f"✅ **Mail Send Recovered**\nSuccessfully sent probe to `{recipient.email}` after previous failure."
                            if recipient.discord_alerts_enabled:
                                send_discord_alert(msg_rec)
                            if recipient.email_alerts_enabled:
                                send_email_alert(msg_rec)
                            if recipient.webhook_alerts_enabled and CONFIG['WEBHOOK_URL']:
                                send_webhook_alert(CONFIG['WEBHOOK_URL'], "Mail Delivery Recovered", msg_rec, recipient.email, status="Closed", event_type="Recovery", probe_guid=probe_guid)
                            recipient.alert_active = False
                    
                    # Update next send time
                    recipient.next_send_at = now + datetime.timedelta(seconds=recipient.send_interval)
                    
                    increment_counter('mail_sent', session_provided=session)
                    logger.info(f"Sent probe {probe_guid} to {recipient.email}")
                except Exception as send_err:
                    err_msg = f"❌ **Mail Send Failure**\nFailed to send probe to `{recipient.email}`."
                    logger.error(
                        "SMTP send failed for %s (%s)",
                        recipient.email,
                        type(send_err).__name__,
                    )
                    increment_counter('send_failure', session_provided=session)
                    
                    # Record failure in DB
                    probe = EmailProbe(
                        guid=probe_guid,
                        status='SEND_ERROR',
                        recipient_email=recipient.email,
                        alert_threshold=recipient.alert_threshold,
                        alert_sent=True
                    )
                    session.add(probe)
                    
                    # Trigger Alert only if not already in alert state
                    if not recipient.alert_active:
                        if recipient.discord_alerts_enabled:
                            send_discord_alert(err_msg)
                        if recipient.email_alerts_enabled:
                            send_email_alert(err_msg)
                        if recipient.webhook_alerts_enabled and CONFIG['WEBHOOK_URL']:
                            send_webhook_alert(CONFIG['WEBHOOK_URL'], "Mail Delivery Alert", err_msg, recipient.email, status="Open", event_type="SendFailure", probe_guid=probe_guid, metadata={"error_type": type(send_err).__name__})
                        recipient.alert_active = True
                    
                    # Still update next send time
                    recipient.next_send_at = now + datetime.timedelta(seconds=recipient.send_interval)

        session.commit()

    except Exception as e:
        logger.error("Send loop failed (%s)", type(e).__name__)
        session.rollback()
    finally:
        session.close()

# --- Global state for fast polling ---
LAST_IMAP_CHECK = datetime.datetime.min

# --- Rate limiting ---
# Hits are stored in the database so limits are shared by all Gunicorn workers
# and survive worker recycling. Each check prunes expired hits for its bucket.
RATE_LIMIT_WINDOW = 60
TOTP_STEP_COUNTER = 'auth:totp_last_step'

def check_rate_limit(bucket, limit, record=True, window=RATE_LIMIT_WINDOW):
    """Returns (allowed, retry_after, remaining) for the caller's IP, recording a hit when allowed."""
    client_key = (request.remote_addr or 'unknown')[:64]
    now = utc_now()
    session_db = Session()
    try:
        session_db.query(RateLimitEvent).filter(
            RateLimitEvent.bucket == bucket,
            RateLimitEvent.created_at < now - datetime.timedelta(seconds=window),
        ).delete(synchronize_session=False)
        hits = session_db.query(RateLimitEvent.created_at).filter_by(
            bucket=bucket, client_key=client_key
        ).order_by(RateLimitEvent.created_at).all()
        if len(hits) >= limit:
            session_db.commit()
            retry_after = max(1, int(window - (now - hits[0][0]).total_seconds()))
            return False, retry_after, 0
        if record:
            session_db.add(RateLimitEvent(bucket=bucket, client_key=client_key, created_at=now))
        session_db.commit()
        return True, 0, limit - len(hits) - (1 if record else 0)
    except Exception as e:
        # Fail closed: an unavailable limiter must not disable brute-force protection.
        logger.error("Rate limit check failed (%s)", type(e).__name__)
        session_db.rollback()
        return False, window, 0
    finally:
        session_db.close()

def clear_rate_limit(bucket):
    """Forgets the caller's hits for a bucket (e.g. after a successful login)."""
    session_db = Session()
    try:
        session_db.query(RateLimitEvent).filter_by(
            bucket=bucket, client_key=(request.remote_addr or 'unknown')[:64]
        ).delete(synchronize_session=False)
        session_db.commit()
    except Exception as e:
        logger.error("Rate limit reset failed (%s)", type(e).__name__)
        session_db.rollback()
    finally:
        session_db.close()

def consume_totp_step(step):
    """Accepts each TOTP time step at most once so a code cannot be replayed."""
    session_db = Session()
    try:
        if not session_db.query(GlobalCounter).filter_by(counter_name=TOTP_STEP_COUNTER).first():
            try:
                session_db.add(GlobalCounter(counter_name=TOTP_STEP_COUNTER, count=0))
                session_db.commit()
            except IntegrityError:
                session_db.rollback()
        # Conditional update keeps the check atomic across workers.
        updated = session_db.query(GlobalCounter).filter(
            GlobalCounter.counter_name == TOTP_STEP_COUNTER,
            GlobalCounter.count < step,
        ).update({GlobalCounter.count: step}, synchronize_session=False)
        session_db.commit()
        return updated == 1
    except Exception as e:
        logger.error("TOTP replay check failed (%s)", type(e).__name__)
        session_db.rollback()
        return False
    finally:
        session_db.close()

# Cache for stats overview
STATS_CACHE = {
    'data': None,
    'timestamp': None
}

MAIL_TEST_ID_RE = re.compile(r'[A-Za-z0-9_-]{16,50}')
# Stored mail-test text is capped: the sender controls the message size.
MAIL_TEST_MAX_CHARS = 256 * 1024

def decode_subject(msg):
    """Decode a Subject header without letting its declared charset raise."""
    parts = []
    for value, charset in decode_header(msg.get("Subject", "")):
        if isinstance(value, bytes):
            try:
                value = value.decode(charset or "utf-8", errors="replace")
            except LookupError:
                value = value.decode("utf-8", errors="replace")
        parts.append(value)
    return "".join(parts)

def subject_tokens(subject, prefix):
    """Whitespace-separated tokens that follow PREFIX in SUBJECT."""
    return subject.split(prefix, 1)[1].split()

def process_probe_message(session, msg, subject, rec_map):
    """Record a returned probe. Returns True when the message is finished."""
    tokens = subject_tokens(subject, "MAILDT-PROBE:")
    if not tokens:
        return True
    guid = tokens[0]
    token = tokens[1] if len(tokens) > 1 else None
    # GUIDs are shown on the public dashboard, so only the private receipt token
    # proves that this message is the probe we sent through the monitored path.
    if not valid_probe_receipt(secret_key, guid, token):
        logger.warning("IMAP: Ignoring probe %s without a valid receipt token.", log_safe(guid, 64))
        return True

    probe = session.query(EmailProbe).filter_by(guid=guid).first()
    if not probe:
        logger.warning("IMAP: Received probe with GUID %s but it's not in our database.", log_safe(guid, 64))
        return True
    if probe.received_at:
        logger.info("Probe %s already marked as received.", probe.guid)
        return True

    probe.received_at = utc_now()
    # Use cached recipient lookup
    recipient = rec_map.get(probe.recipient_email)
    if recipient and recipient.alert_active:
        msg_rec = f"✅ **Mail Delivery Recovered**\nProbe `{probe.guid}` to `{probe.recipient_email}` has arrived.\nLatency: {probe.latency:.2f}s"
        if recipient.discord_alerts_enabled:
            send_discord_alert(msg_rec)
        if recipient.email_alerts_enabled:
            send_email_alert(msg_rec)
        if recipient.webhook_alerts_enabled and CONFIG['WEBHOOK_URL']:
            send_webhook_alert(CONFIG['WEBHOOK_URL'], "Mail Delivery Check Recovered", msg_rec, recipient.email, status="Closed", event_type="Recovery", probe_guid=probe.guid, metadata={"latency_seconds": probe.latency})
        recipient.alert_active = False

    auth_headers = []
    for header_name in ["Authentication-Results", "Authentication-Results-Original", "Received-SPF", "X-Forefront-Antispam-Report"]:
        values = msg.get_all(header_name)
        if values:
            for v in values:
                auth_headers.append(f"{header_name.lower()}: {str(v).lower()}")

    combined_auth = " ".join(auth_headers)

    # Parse SPF
    if re.search(r'\bspf=pass\b', combined_auth) or re.search(r'received-spf:\s*pass', combined_auth):
        probe.spf_status = "pass"
    elif re.search(r'\bspf=(fail|softfail|temperror|permerror)\b', combined_auth) or re.search(r'received-spf:\s*(fail|softfail)', combined_auth):
        probe.spf_status = "fail"
    else:
        probe.spf_status = "unknown"

    # Parse DKIM
    if re.search(r'\bdkim=pass\b', combined_auth):
        probe.dkim_status = "pass"
    elif re.search(r'\bdkim=(fail|temperror|permerror)\b', combined_auth):
        probe.dkim_status = "fail"
    else:
        probe.dkim_status = "unknown"

    # Parse DMARC
    if re.search(r'\bdmarc=pass\b', combined_auth) or re.search(r'\bdmarc=bestguesspass\b', combined_auth):
        probe.dmarc_status = "pass"
    elif re.search(r'\bdmarc=(fail|temperror|permerror)\b', combined_auth):
        probe.dmarc_status = "fail"
    else:
        probe.dmarc_status = "unknown"

    # Log empty or unknown for debugging
    if "unknown" in [probe.spf_status, probe.dkim_status, probe.dmarc_status]:
        logger.info(
            "[DEBUG] Auth results incomplete for %s. SPF: %s, DKIM: %s, DMARC: %s. Headers found: %s",
            probe.guid, probe.spf_status, probe.dkim_status, probe.dmarc_status, log_safe(combined_auth, 500),
        )

    # Increment failure counters
    if probe.spf_status == 'fail':
        increment_counter('spf_fail', session_provided=session)
    if probe.dkim_status == 'fail':
        increment_counter('dkim_fail', session_provided=session)
    if probe.dmarc_status == 'fail':
        increment_counter('dmarc_fail', session_provided=session)

    # Trigger Alerts for Auth Failures & Unknowns
    auth_issues = []
    if probe.spf_status in ['fail', 'unknown']:
        auth_issues.append(f"SPF: {probe.spf_status}")
    if probe.dkim_status in ['fail', 'unknown']:
        auth_issues.append(f"DKIM: {probe.dkim_status}")
    if probe.dmarc_status in ['fail', 'unknown']:
        auth_issues.append(f"DMARC: {probe.dmarc_status}")

    if auth_issues and recipient:
        issue_summary = ", ".join(auth_issues)
        err_msg = f"⚠️ **Mail Authentication Alert**\nProbe `{probe.guid}` to `{probe.recipient_email}` returned with auth issues.\n**{issue_summary}**\nHeaders: \n```{combined_auth[:1000]}```"

        if recipient.discord_alerts_enabled:
            send_discord_alert(err_msg)
        if recipient.email_alerts_enabled:
            send_email_alert(err_msg)
        if recipient.webhook_alerts_enabled:
            url = CONFIG['WEBHOOK_URL'] or recipient.webhook_url
            if url:
                send_webhook_alert(url, "Mail Authentication Alert", err_msg, recipient.email, status="Warning", event_type="AuthFailure", probe_guid=probe.guid, metadata={"spf": probe.spf_status, "dkim": probe.dkim_status, "dmarc": probe.dmarc_status})

    probe.status = 'RECEIVED'
    increment_counter('mail_received', session_provided=session)
    session.commit()
    logger.info("Received probe %s.", probe.guid)
    return True

def process_test_message(session, msg, subject):
    """Store a mail-tester result. Returns True when the message is finished."""
    tokens = subject_tokens(subject, "MAILDT-TEST:")
    test_id = tokens[0] if tokens else ''
    # Only store results for tests a visitor actually started, once each.
    if not MAIL_TEST_ID_RE.fullmatch(test_id) or not session.get(ActiveTestSignal, test_id):
        logger.warning("IMAP: Ignoring mail test %s that is not active.", log_safe(test_id, 64))
        return True
    if session.query(MailTest).filter_by(test_id=test_id).first():
        logger.info("Mail test %s already recorded.", test_id)
        return True

    # Extract headers and body
    headers_str = ""
    for k, v in msg.items():
        headers_str += f"{k}: {v}\n"

    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                body = (part.get_payload(decode=True) or b"").decode(errors='replace')
                break
    else:
        body = (msg.get_payload(decode=True) or b"").decode(errors='replace')

    # Basic Auth Results from headers
    auth_results = str(msg.get("Authentication-Results", "")).lower()
    spf = "unknown"
    if "spf=pass" in auth_results:
        spf = "pass"
    elif "spf=fail" in auth_results:
        spf = "fail"

    dkim = "unknown"
    if "dkim=pass" in auth_results:
        dkim = "pass"
    elif "dkim=fail" in auth_results:
        dkim = "fail"

    dmarc = "unknown"
    if "dmarc=pass" in auth_results:
        dmarc = "pass"
    elif "dmarc=fail" in auth_results:
        dmarc = "fail"

    # Decode Spam Headers
    headers_dict = {k: v for k, v in msg.items()}
    spam_report = json.dumps(decode_spam_headers(headers_dict))

    # Save test result, truncated to the column sizes so a long header cannot
    # make the insert fail on every poll.
    session.add(MailTest(
        test_id=test_id,
        subject=subject[:255],
        sender=str(msg.get("From", ""))[:120],
        body=body[:MAIL_TEST_MAX_CHARS],
        headers=headers_str[:MAIL_TEST_MAX_CHARS],
        spf_status=spf,
        dkim_status=dkim,
        dmarc_status=dmarc,
        spam_report=spam_report
    ))
    session.commit()
    logger.info("Received mail test %s", test_id)
    return True

def process_inbox_message(mail, session, e_id, rec_map):
    """Handle one message inside its own failure boundary.

    Messages that are processed, or that can never succeed (malformed,
    unknown, forged), are flagged for deletion so they cannot block later
    polls. Database failures are rolled back and the message is kept for retry
    without poisoning the session for the rest of the batch.
    """
    done = False
    try:
        res, msg_data = mail.fetch(e_id, "(RFC822)")
        if res != "OK":
            logger.warning("IMAP: Fetch failed for message %s", log_safe(e_id, 32))
            return
        for response_part in msg_data:
            if not isinstance(response_part, tuple):
                continue
            msg = email.message_from_bytes(response_part[1])
            subject = decode_subject(msg)
            logger.info("IMAP: Processing email with subject: %s", log_safe(subject))

            if "MAILDT-PROBE:" in subject:
                done = process_probe_message(session, msg, subject, rec_map)
            elif "MAILDT-TEST:" in subject:
                done = process_test_message(session, msg, subject)
            else:
                done = True
    except SQLAlchemyError as db_err:
        session.rollback()
        logger.error("IMAP: Database error for message %s (%s); will retry", log_safe(e_id, 32), type(db_err).__name__)
        return
    except Exception as parse_err:
        session.rollback()
        logger.error("IMAP: Discarding unprocessable message %s (%s)", log_safe(e_id, 32), type(parse_err).__name__)
        done = True

    if done:
        try:
            mail.store(e_id, '+FLAGS', r'\Deleted')
        except imaplib.IMAP4.error as store_err:
            logger.warning("IMAP: Could not flag message %s (%s)", log_safe(e_id, 32), type(store_err).__name__)

def check_inbox():
    """Checks IMAP for returned probe emails and active tests."""
    global LAST_IMAP_CHECK

    if not CONFIG['IMAP_HOST']:
        logger.warning("IMAP not configured. Skipping check.")
        return

    now = utc_now()
    session = Session()
    mail = None
    try:
        # Cleanup expired signals (older than 10 mins)
        cutoff = now - datetime.timedelta(minutes=10)
        session.query(ActiveTestSignal).filter(ActiveTestSignal.created_at < cutoff).delete()
        session.commit()

        # No more internal throttling here, rely on scheduler interval
        LAST_IMAP_CHECK = now

        mail = connect_imap()
        mail.login(CONFIG['IMAP_USER'], CONFIG['IMAP_PASS'])
        mail.select("INBOX") # Use uppercase INBOX for better compatibility

        # Search for emails with our subject prefix
        # We search for both PROBE and TEST
        status, messages = mail.search(None, '(OR (SUBJECT "MAILDT-PROBE:") (SUBJECT "MAILDT-TEST:"))')

        if status != "OK":
            logger.warning("IMAP search failed: %s", log_safe(status, 32))
            return

        email_ids = messages[0].split()
        rec_map = {}
        if email_ids:
            logger.info(f"IMAP: Found {len(email_ids)} potential probe/test emails.")
            # Pre-cache recipients for faster lookup
            rec_map = {r.email: r for r in session.query(Recipient).all()}

        for e_id in email_ids:
            process_inbox_message(mail, session, e_id, rec_map)

        mail.expunge()
        mail.close()

    except Exception as e:
        session.rollback()
        logger.error("Inbox check failed (%s)", type(e).__name__)
    finally:
        if mail is not None:
            try:
                mail.logout()
            except Exception as logout_err:
                logger.debug("IMAP logout failed (%s)", type(logout_err).__name__)
        session.close()

def send_discord_alert(message):
    if not CONFIG['DISCORD_WEBHOOK_URL']:
        return
    try:
        requests.post(CONFIG['DISCORD_WEBHOOK_URL'], json={"content": message}, timeout=20)
    except Exception as e:
        logger.error("Discord alert failed (%s)", type(e).__name__)

def send_email_alert(message):
    """Sends a formatted HTML alert email."""
    if not CONFIG['ALERT_MAIL_RECIPIENT'] or not CONFIG['SMTP_HOST']:
        logger.warning("[DEBUG] Email alert skipped: ALERT_MAIL_RECIPIENT or SMTP_HOST not set.")
        return

    try:
        # Alert text can carry headers from received mail; escape it before
        # adding trusted line-break markup.
        html_message = html_escape(message).replace('\n', '<br>')
        
        # Create HTML email for alert
        html_body = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: sans-serif; background-color: #f4f4f4; padding: 20px; }}
                .container {{ max-width: 600px; margin: 0 auto; background: white; border-radius: 8px; overflow: hidden; border: 1px solid #ddd; }}
                .header {{ background: #dc3545; color: white; padding: 20px; text-align: center; }}
                .header.recovery {{ background: #198754; }}
                .content {{ padding: 30px; line-height: 1.6; color: #333; }}
                .footer {{ background: #eee; padding: 10px; text-align: center; font-size: 12px; color: #777; }}
                .code-block {{ background: #f8f9fa; border: 1px solid #eee; padding: 10px; font-family: monospace; word-break: break-all; border-radius: 4px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header {'recovery' if 'Recovered' in message else ''}">
                    <h2>MailDT Alert Notification</h2>
                </div>
                <div class="content">
                    <p>An event occurred in your mail delivery monitoring system:</p>
                    <div class="code-block">
                        {html_message}
                    </div>
                    <p>Please check the <a href="http://localhost:5000">Dashboard</a> for more details.</p>
                </div>
                <div class="footer">
                    Sent by MailDT &bull; Automated Monitoring
                </div>
            </div>
        </body>
        </html>
        """

        msg = MIMEText(html_body, 'html')
        msg['Subject'] = f"MailDT Alert: {'Recovery' if 'Recovered' in message else 'Incident'} Detected"
        msg['From'] = CONFIG['SMTP_USER']
        msg['To'] = CONFIG['ALERT_MAIL_RECIPIENT']

        with connect_smtp() as server:
            server.login(CONFIG['SMTP_USER'], CONFIG['SMTP_PASS'])
            server.sendmail(CONFIG['SMTP_USER'], [CONFIG['ALERT_MAIL_RECIPIENT']], msg.as_string())
        
        logger.info(f"[DEBUG] Email alert sent to {CONFIG['ALERT_MAIL_RECIPIENT']}")

    except Exception as e:
        logger.error("Email alert failed (%s)", type(e).__name__)

def send_webhook_alert(webhook_url, subject, description, recipient_email=None, status="Open", event_type="Unknown", probe_guid=None, metadata=None):
    """Sends a JSON webhook alert."""
    if not webhook_url:
        return

    tenant = ""
    if recipient_email and '@' in recipient_email:
        tenant = recipient_email.split('@')[1]

    payload = {
        "subject": subject,
        "description": description,
        "event_type": event_type,
        "recipient_email": recipient_email,
        "probe_guid": probe_guid,
        "Tenant": tenant,
        "Status": status,
        "timestamp": utc_now().isoformat() + "Z",
        "metadata": metadata or {}
    }

    try:
        response = requests.post(
            webhook_url,
            json=payload,
            headers={"Content-Type": "application/json"},
            timeout=CONFIG['WEBHOOK_TIMEOUT']
        )
        response.raise_for_status()
        logger.info("Webhook alert sent successfully")
    except Exception as e:
        logger.error("Webhook alert failed (%s)", type(e).__name__)

def check_delays():
    """Checks for emails sent > their specific alert_threshold ago that haven't arrived."""
    session = Session()
    try:
        now = utc_now()
        
        # Cache all recipients to avoid N+1 queries in the loop
        recipients = session.query(Recipient).all()
        recipients_map = {r.email: r for r in recipients}
        
        # Find all pending probes that haven't alerted yet
        pending_probes = session.query(EmailProbe).filter(
            EmailProbe.status == 'PENDING',
            EmailProbe.alert_sent == False
        ).all()

        for probe in pending_probes:
            # Use probe specific threshold, fallback to global default if null (for old records)
            threshold = probe.alert_threshold or CONFIG['ALERT_THRESHOLD']
            deadline = probe.sent_at + datetime.timedelta(seconds=threshold)
            
            if now > deadline:
                logger.info(f"[DEBUG] Delay Detected: Probe {probe.guid} for {probe.recipient_email} exceeded threshold ({threshold}s). Deadline was {deadline}")
                probe.status = 'MISSING'
                probe.alert_sent = True
                
                # Use the cached recipient lookup
                recipient = recipients_map.get(probe.recipient_email)
                if recipient:
                    if not recipient.alert_active:
                        logger.info(f"[DEBUG] Alerting: Probe {probe.guid} is the first failure. Sending notification.")
                        msg = f"⚠️ **Mail Delivery Alert**\nProbe `{probe.guid}` to `{probe.recipient_email}` sent at {probe.sent_at} is missing (> {threshold}s)."
                        
                        if recipient.discord_alerts_enabled:
                            send_discord_alert(msg)
                        
                        if recipient.email_alerts_enabled:
                            send_email_alert(msg)
                        
                        if recipient.webhook_alerts_enabled:
                            url = CONFIG['WEBHOOK_URL'] or recipient.webhook_url
                            if url:
                                send_webhook_alert(url, "Mail Delivery Delay Alert", msg, recipient.email, status="Open", event_type="DeliveryDelay", probe_guid=probe.guid, metadata={"threshold_seconds": threshold, "sent_at": probe.sent_at.isoformat() + "Z"})
                        
                        increment_counter('alert_sent', session_provided=session)
                        recipient.alert_active = True
                    else:
                        logger.info(f"[DEBUG] Alerting: Probe {probe.guid} missing, but {recipient.email} already in alert state. Skipping duplicate notification.")
                else:
                    logger.warning(f"Probe {probe.guid} has no matching recipient record.")
            else:
                # Optional: Log how long until expiration
                remaining = (deadline - now).total_seconds()
                if remaining < 60: # Only log if close to expiration
                    logger.info(f"[DEBUG] Monitoring: Probe {probe.guid} for {probe.recipient_email} expires in {remaining:.1f}s")

        session.commit()

    except Exception as e:
        logger.error("Delay check failed (%s)", type(e).__name__)
    finally:
        session.close()


# --- Flask App ---
app = Flask(__name__)
app.secret_key = secret_key
app.config.update(
    MAX_CONTENT_LENGTH=1024 * 1024,
    PERMANENT_SESSION_LIFETIME=datetime.timedelta(hours=8),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=True,
)

_app_initialized = False

@app.before_request
def initialize_app():
    """Runs once before the first request to initialize the database."""
    global _app_initialized
    if not _app_initialized:
        logger.info("Initializing application database...")
        try:
            run_migrations()
            # Only reset alert states if we are the main app (not scheduler)
            if SERVICE_NAME == 'web':
                reset_alert_states()
            _app_initialized = True
            logger.info("Application initialization complete.")
        except Exception as e:
            logger.error("CRITICAL: application initialization failed (%s)", type(e).__name__)
            # In a real app we might want to exit, but here we'll let it retry next request
            # or show errors.

@app.route('/health')
def health():
    return {"status": "running"}, 200

@app.context_processor
def inject_config():
    return dict(config=CONFIG, is_authenticated=is_authenticated(), csp_nonce=csp_nonce())


def csp_nonce():
    """Per-request nonce that authorizes the templates' own inline scripts."""
    if 'csp_nonce' not in g:
        g.csp_nonce = secrets.token_urlsafe(16)
    return g.csp_nonce

# Forwarded headers are authoritative only from explicitly trusted immediate peers.
if CONFIG['TRUSTED_PROXY_CIDRS']:
    app.wsgi_app = TrustedProxyMiddleware(
        app.wsgi_app,
        CONFIG['TRUSTED_PROXY_CIDRS'],
    )


@app.after_request
def apply_security_headers(response):
    if request.endpoint in {'api_mail_tester_check', 'serve_custom_icon'}:
        response.cache_control.no_store = True
        response.cache_control.private = True
    # Routes serving user content (custom icons) set a stricter policy themselves.
    if 'Content-Security-Policy' not in response.headers:
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            f"script-src 'self' 'nonce-{csp_nonce()}'; font-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'self'; form-action 'self'; object-src 'none'"
        )
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    if request.is_secure:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response


SESSION_EPOCH_COUNTER = 'auth:session_epoch'


def current_session_epoch():
    """Number of logouts so far; None (fail closed) when it cannot be read."""
    if 'session_epoch' not in g:
        try:
            # Own connection: this runs mid-request and must not disturb the scoped session.
            with engine.connect() as connection:
                g.session_epoch = connection.execute(
                    select(GlobalCounter.count).where(GlobalCounter.counter_name == SESSION_EPOCH_COUNTER)
                ).scalar() or 0
        except Exception as e:
            logger.error("Session epoch lookup failed (%s)", type(e).__name__)
            g.session_epoch = None
    return g.session_epoch


def revoke_sessions():
    """Invalidate every issued session cookie, so a copied cookie dies at logout.

    Returns False when the revocation could not be stored.
    """
    session_db = Session()
    try:
        updated = session_db.query(GlobalCounter).filter_by(counter_name=SESSION_EPOCH_COUNTER).update(
            {GlobalCounter.count: GlobalCounter.count + 1}, synchronize_session=False
        )
        if not updated:
            session_db.add(GlobalCounter(counter_name=SESSION_EPOCH_COUNTER, count=1))
        session_db.commit()
        return True
    except Exception as e:
        logger.error("Session revocation failed (%s)", type(e).__name__)
        session_db.rollback()
        return False
    finally:
        session_db.close()
        g.pop('session_epoch', None)


def is_authenticated():
    if not (
        constant_time_equals(session.get('user', ''), CONFIG['ADMIN_USER'])
        and constant_time_equals(session.get('session_version', ''), AUTH_SESSION_VERSION)
    ):
        return False
    # Sessions from before the last logout are rejected (missing epoch means 0).
    epoch = current_session_epoch()
    return epoch is not None and session.get('session_epoch', 0) == epoch


def csrf_token():
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


app.jinja_env.globals['csrf_token'] = csrf_token


def csrf_protected(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if request.method in {'GET', 'HEAD', 'OPTIONS'}:
            return f(*args, **kwargs)
        expected = session.get('_csrf_token', '')
        supplied = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token', '')
        if not expected or not constant_time_equals(expected, supplied):
            if request.is_json or request.path.startswith('/api/'):
                return jsonify({'error': 'Invalid CSRF token'}), 403
            return 'Invalid CSRF token', 403
        return f(*args, **kwargs)
    return decorated_function

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if is_authenticated():
            return f(*args, **kwargs)
        
        if request.is_json or request.path.startswith('/api/'):
             return jsonify({"error": "Unauthorized"}), 401
             
        return redirect(url_for('login', next=request.path))
    return decorated_function

@app.route('/login', methods=['GET', 'POST'])
def login():
    # Rate Limiting: 5 login attempts per minute per IP
    now = time.time()

    allowed, retry_after, _ = check_rate_limit('login', 5, record=False)
    if not allowed:
        return render_template('login.html', error=f"Too many attempts. Please wait {retry_after}s.", show_totp=False, retry_after=retry_after)

    if request.method == 'POST':
        expected_csrf = session.get('_csrf_token', '')
        supplied_csrf = request.form.get('csrf_token', '')
        if not expected_csrf or not constant_time_equals(expected_csrf, supplied_csrf):
            return render_template(
                'login.html', error='Invalid CSRF token', show_totp=False
            ), 403

        username = request.form.get('username')
        password = request.form.get('password')
        totp_code = request.form.get('totp')
        
        # Track attempt
        allowed, retry_after, _ = check_rate_limit('login', 5)
        if not allowed:
            return render_template('login.html', error=f"Too many attempts. Please wait {retry_after}s.", show_totp=False, retry_after=retry_after)

        pending_user = session.get('pending_totp_user')
        pending_at = session.get('pending_totp_at', 0)
        if pending_user and totp_code and CONFIG['ADMIN_TOTP_SECRET']:
            pending_valid = (
                constant_time_equals(pending_user, CONFIG['ADMIN_USER'])
                and now - float(pending_at) <= 300
            )
            totp = pyotp.TOTP(CONFIG['ADMIN_TOTP_SECRET'])
            step = totp_matched_step(totp, totp_code, datetime.datetime.now(datetime.UTC))
            if not pending_valid or step is None or not consume_totp_step(step):
                return render_template(
                    'login.html', error='Invalid TOTP code', show_totp=True
                )
            next_endpoint = session.get('pending_next_endpoint')
        else:
            valid_credentials = (
                username is not None
                and password is not None
                and constant_time_equals(username, CONFIG['ADMIN_USER'])
                and constant_time_equals(password, CONFIG['ADMIN_PASSWORD'])
            )
            if not valid_credentials:
                return render_template(
                    'login.html', error='Invalid credentials', show_totp=False
                )
            next_endpoint = safe_login_endpoint(request.args.get('next'))
            if CONFIG['ADMIN_TOTP_SECRET']:
                session['pending_totp_user'] = CONFIG['ADMIN_USER']
                session['pending_totp_at'] = now
                session['pending_next_endpoint'] = next_endpoint
                return render_template('login.html', show_totp=True)

        epoch = current_session_epoch()
        if epoch is None:
            return render_template(
                'login.html', error='Sign-in is temporarily unavailable. Please try again.', show_totp=False
            ), 503
        session.clear()
        session['user'] = CONFIG['ADMIN_USER']
        session['session_version'] = AUTH_SESSION_VERSION
        session['session_epoch'] = epoch
        session.permanent = True
        csrf_token()
        clear_rate_limit('login')
        if next_endpoint == 'settings':
            destination = url_for('settings')
        elif next_endpoint == 'homepage':
            destination = url_for('homepage')
        else:
            destination = url_for('index')
        return redirect(destination)
    
    return render_template('login.html', show_totp=False)

@app.route('/logout', methods=['POST'])
@login_required
@csrf_protected
def logout():
    # Keep the session on failure so the administrator can retry the revocation.
    if not revoke_sessions():
        return 'Logout failed: sessions could not be revoked. Please try again.', 503
    session.clear()
    return redirect(url_for('login'))

@app.route('/')
def home_page():
    session_db = Session()
    is_logged_in = is_authenticated()
    try:
        query = session_db.query(CustomWidget)
        if not is_logged_in:
            query = query.filter(CustomWidget.is_private == False)
        
        custom_widgets = query.order_by(CustomWidget.order).all()
        widgets_data = [{
            'id': w.id,
            'title': w.title,
            'url': w.url,
            'icon': w.icon,
            'image_path': w.image_path,
            'is_private': w.is_private,
            'color': w.color,
            'size': w.size,
            'order': w.order
        } for w in custom_widgets]
        return render_template('home.html', custom_widgets=widgets_data)
    finally:
        session_db.close()

@app.route('/dashboard')
def index():
    return render_template('index.html')

@app.route('/settings')
@login_required
def settings():
    # Hide passwords for display
    safe_config = CONFIG.copy()
    if safe_config['SMTP_PASS']: safe_config['SMTP_PASS'] = '********'  # nosec
    if safe_config['IMAP_PASS']: safe_config['IMAP_PASS'] = '********'  # nosec
    if safe_config['ADMIN_PASSWORD']: safe_config['ADMIN_PASSWORD'] = '********'  # nosec
    if safe_config['ADMIN_TOTP_SECRET']: safe_config['ADMIN_TOTP_SECRET'] = '********'  # nosec
    if safe_config['DISCORD_WEBHOOK_URL']: safe_config['DISCORD_WEBHOOK_URL'] = '********'  # nosec
    if safe_config['WEBHOOK_URL']: safe_config['WEBHOOK_URL'] = '********'  # nosec
    
    # Mask Database URL password
    import re
    if safe_config['DATABASE_URL']:
        safe_config['DATABASE_URL'] = re.sub(r'(://[^:]+):([^@]+)@', r'\1:********@', safe_config['DATABASE_URL'])
        
    return render_template('settings.html', config=safe_config)

@app.route('/api/scheduler/health')
@login_required
def api_scheduler_health():
    try:
        # Scheduler is reachable via docker service name
        response = requests.get("http://scheduler:5001/health", timeout=2)
        return jsonify(response.json())
    except Exception as e:
        logger.warning("Scheduler health check failed (%s)", type(e).__name__)
        return jsonify({"status": "error", "message": "scheduler unavailable"}), 503

@app.route('/recipients')
@login_required
def recipients_page():
    return render_template('recipients.html', imap_user=CONFIG['IMAP_USER'])

@app.route('/mail-tester')
def mail_tester_page():
    return render_template('mail_tester.html', imap_user=CONFIG['IMAP_USER'])

@app.route('/system-diagnostics')
@login_required
def system_diagnostics_page():
    return render_template('system_diagnostics.html')

@app.route('/api/diagnostics/run')
@login_required
def api_diagnostics_run():
    results = {
        'smtp': {'status': 'pending', 'details': []},
        'imap': {'status': 'pending', 'details': []},
        'dns': {'status': 'pending', 'details': []},
    }

    # 1. SMTP Check
    try:
        if CONFIG['SMTP_HOST']:
            results['smtp']['details'].append(f"Connecting to {CONFIG['SMTP_HOST']}:{CONFIG['SMTP_PORT']}...")
            with connect_smtp(timeout=20) as s:
                code, resp = s.ehlo()
                results['smtp']['details'].append(f"EHLO Response: {code}")
                
                # Check Auth
                try:
                    s.login(CONFIG['SMTP_USER'], CONFIG['SMTP_PASS'])
                    results['smtp']['details'].append("Authentication: Success")
                    results['smtp']['status'] = 'success'
                except Exception as e:
                    logger.warning("SMTP authentication check failed (%s)", type(e).__name__)
                    results['smtp']['details'].append("Authentication failed")
                    results['smtp']['status'] = 'warning'
        else:
            results['smtp']['status'] = 'skipped'
            results['smtp']['details'].append("SMTP Host not configured")
    except ssl.SSLCertVerificationError:
        logger.warning("SMTP certificate verification failed")
        results['smtp']['status'] = 'danger'
        results['smtp']['details'].append("TLS certificate verification failed (set MAIL_TLS_CA_FILE for a private CA)")
    except Exception as e:
        logger.warning("SMTP connection check failed (%s)", type(e).__name__)
        results['smtp']['status'] = 'danger'
        results['smtp']['details'].append("Connection failed")

    # 2. IMAP Check
    try:
        if CONFIG['IMAP_HOST']:
            results['imap']['details'].append(f"Connecting to {CONFIG['IMAP_HOST']}:{CONFIG['IMAP_PORT']}...")
            with connect_imap(timeout=20) as m:
                results['imap']['details'].append(f"Capabilities: {m.capabilities}")
                try:
                    m.login(CONFIG['IMAP_USER'], CONFIG['IMAP_PASS'])
                    results['imap']['details'].append("Authentication: Success")
                    results['imap']['status'] = 'success'
                except Exception as e:
                    logger.warning("IMAP authentication check failed (%s)", type(e).__name__)
                    results['imap']['details'].append("Authentication failed")
                    results['imap']['status'] = 'warning'
        else:
            results['imap']['status'] = 'skipped'
            results['imap']['details'].append("IMAP Host not configured")
    except ssl.SSLCertVerificationError:
        logger.warning("IMAP certificate verification failed")
        results['imap']['status'] = 'danger'
        results['imap']['details'].append("TLS certificate verification failed (set MAIL_TLS_CA_FILE for a private CA)")
    except Exception as e:
        logger.warning("IMAP connection check failed (%s)", type(e).__name__)
        results['imap']['status'] = 'danger'
        results['imap']['details'].append("Connection failed")

    # 3. DNS Check (for the SMTP/IMAP domain)
    try:
        # Determine domain from SMTP_USER
        domain = ""
        if CONFIG['SMTP_USER'] and '@' in CONFIG['SMTP_USER']:
            domain = CONFIG['SMTP_USER'].split('@')[1]
        
        if domain:
            results['dns']['details'].append(f"Analyzing domain: {domain}")
            
            # MX Records
            try:
                mxs = dns.resolver.resolve(domain, 'MX')
                for mx in mxs:
                    results['dns']['details'].append(f"MX Record: {mx.exchange} (Priority: {mx.preference})")
            except dns.exception.DNSException:
                results['dns']['details'].append("MX Records: Not found")

            # SPF
            try:
                txts = dns.resolver.resolve(domain, 'TXT')
                spf_found = False
                for txt in txts:
                    if 'v=spf1' in str(txt):
                        results['dns']['details'].append(f"SPF Record: {str(txt)}")
                        spf_found = True
                if not spf_found: results['dns']['details'].append("SPF Record: Missing")
            except dns.exception.DNSException:
                results['dns']['details'].append("SPF Record: Lookup failed")

            # DMARC
            try:
                dmarc = dns.resolver.resolve(f'_dmarc.{domain}', 'TXT')
                for d in dmarc:
                    results['dns']['details'].append(f"DMARC Record: {str(d)}")
            except dns.exception.DNSException:
                results['dns']['details'].append("DMARC Record: Missing or failed")
            
            # PTR (Reverse DNS) of SMTP Host
            try:
                ip = socket.gethostbyname(CONFIG['SMTP_HOST'])
                results['dns']['details'].append(f"SMTP Host IP: {ip}")
                try:
                    ptr = socket.gethostbyaddr(ip)
                    results['dns']['details'].append(f"Reverse DNS (PTR): {ptr[0]}")
                except socket.herror:
                    results['dns']['details'].append("Reverse DNS (PTR): Not found")
            except socket.gaierror as error:
                logger.debug("SMTP hostname lookup failed: %s", error)

            results['dns']['status'] = 'success'
        else:
            results['dns']['status'] = 'skipped'
            results['dns']['details'].append("Could not determine domain from SMTP_USER")
    except Exception as e:
        logger.warning("DNS analysis failed (%s)", type(e).__name__)
        results['dns']['status'] = 'danger'
        results['dns']['details'].append("DNS analysis failed")

    return jsonify(results)

@app.route('/smtp-test')
@login_required
def smtp_test_page():
    return render_template('smtp_test.html', host=CONFIG['SMTP_HOST'])

@app.route('/blacklist-check')
def blacklist_check_page():
    return render_template('blacklist_check.html')

# Bounds for one decoder run, on top of the request size limit and rate limit.
DECODER_TIMEOUT = 30
DECODER_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
DECODER_MAX_HEADER_CHARS = 256 * 1024
DECODER_MAX_RECEIVED_HOPS = 100
RECEIVED_HEADER_RE = re.compile(r'^received:', re.I | re.M)

class DecoderOutputTooLarge(Exception):
    pass

def run_decoder(cmd, timeout=DECODER_TIMEOUT, max_bytes=DECODER_MAX_OUTPUT_BYTES):
    """Run the decoder, reading at most MAX_BYTES from each output stream."""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)  # nosec
    captured = {}
    exceeded = threading.Event()

    def pump(name, stream):
        buf = bytearray()
        while chunk := stream.read1(65536):
            if len(buf) + len(chunk) > max_bytes:
                exceeded.set()
                proc.kill()
                break
            buf += chunk
        captured[name] = bytes(buf)

    pumps = [threading.Thread(target=pump, args=(name, stream), daemon=True)
             for name, stream in (('stdout', proc.stdout), ('stderr', proc.stderr))]
    for t in pumps:
        t.start()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise
    finally:
        for t in pumps:
            t.join(timeout=5)
        proc.stdout.close()
        proc.stderr.close()

    if exceeded.is_set():
        raise DecoderOutputTooLarge()
    return subprocess.CompletedProcess(
        cmd, proc.returncode,
        stdout=captured.get('stdout', b'').decode('utf-8', errors='replace'),
        stderr=captured.get('stderr', b'').decode('utf-8', errors='replace'),
    )

@app.route('/decode-spam')
def decode_spam_page():
    return render_template('decode_spam.html')

@app.route('/api/decode-spam', methods=['POST'])
def api_decode_spam():
    # Rate Limiting: 5 per minute per IP
    allowed, retry_after, remaining = check_rate_limit('decode-spam', 5)
    if not allowed:
        return jsonify({
            'error': 'Rate limit exceeded', 
            'message': f'Please wait {retry_after} seconds before running another analysis.',
            'retry_after': retry_after
        }), 429

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = {}
    raw_headers = payload.get('headers', '')
    if not isinstance(raw_headers, str) or not raw_headers.strip():
        return jsonify({'error': 'No headers provided'}), 400
    raw_headers = raw_headers.strip()
    if len(raw_headers) > DECODER_MAX_HEADER_CHARS:
        return jsonify({'error': f'Headers are too large (limit {DECODER_MAX_HEADER_CHARS // 1024} KiB)'}), 413
    if len(RECEIVED_HEADER_RE.findall(raw_headers)) > DECODER_MAX_RECEIVED_HOPS:
        return jsonify({'error': f'Too many Received headers (limit {DECODER_MAX_RECEIVED_HOPS})'}), 400

    # Record usage
    record_usage('decode-spam')

    tmp_path = None
    try:
        legacy = payload.get('legacy') is True

        # 1. Create a temporary file for the headers
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt', encoding='utf-8') as tmp:
            tmp.write(raw_headers)
            tmp_path = tmp.name

        # 2. Run the decoder. Only authenticated users may make the server perform
        # DNS and IP-geolocation lookups for addresses found in the pasted headers.
        resolve_flag = '-r' if is_authenticated() else '-R'
        # Both modes go through the wrapper, which applies the memory and output
        # budgets; legacy mode keeps the official script's ANSI text output.
        if legacy:
            cmd = [sys.executable, 'decode_wrapper.py', '--legacy', resolve_flag, tmp_path]
        else:
            cmd = [sys.executable, 'decode_wrapper.py', '-f', 'json', resolve_flag, tmp_path]
        result = run_decoder(cmd)
        
        if result.returncode != 0:
            # Keep tracebacks and paths server-side; callers only get a generic error.
            logger.error(
                "Decoder exited with status %s: %s",
                result.returncode, (result.stderr or '').strip()[-1000:],
            )
            return jsonify({'error': 'Decoder failed to analyze the supplied headers'}), 500

        if legacy:
            return jsonify({'legacy_output': result.stdout, 'remaining_quota': remaining})

        # 4. Parse JSON output
        try:
            decoded_data = json.loads(result.stdout)
            # The script returns a dictionary of tests. We convert it to a list for easier frontend rendering
            report = []
            for test_name, data in decoded_data.items():
                report.append({
                    'name': test_name,
                    'header': data.get('header', ''),
                    'description': data.get('description', ''),
                    'value': data.get('value', ''),
                    'analysis': data.get('analysis', '')
                })
            return jsonify({'report': report, 'remaining_quota': remaining})
        except json.JSONDecodeError:
            return jsonify({'error': 'Failed to parse decoder output as JSON'}), 500

    except subprocess.TimeoutExpired:
        return jsonify({'error': f'Decoding timed out ({DECODER_TIMEOUT}s)'}), 504
    except DecoderOutputTooLarge:
        return jsonify({'error': 'Decoder report exceeded the size limit'}), 413
    except Exception as e:
        logger.error("Decoder failed (%s)", type(e).__name__)
        return jsonify({'error': 'Decoder failed'}), 500
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)

@app.route('/whois')
def whois_page():
    if not CONFIG['ENABLE_WHOIS']:
        return redirect(url_for('index'))
    return render_template('whois.html', whois_url=CONFIG['WHOIS_URL'])

@app.route('/web-check')
def web_check_page():
    if not CONFIG['ENABLE_WEBCHECK']:
        return redirect(url_for('index'))
    return render_template('web_check.html', webcheck_url=CONFIG['WEBCHECK_URL'])

# One public blacklist request may check the target plus a few MX addresses,
# all within a single wall-clock budget.
BLACKLIST_MAX_MX_HOSTS = 5
BLACKLIST_MAX_MX_ADDRESSES = 3
BLACKLIST_DEADLINE = 25

@app.route('/api/diagnostics/blacklist')
def api_blacklist_check():
    # Rate Limiting: 2 per minute per IP
    allowed, retry_after, remaining = check_rate_limit('blacklist', 2)
    if not allowed:
        return jsonify({
            'error': 'Rate limit exceeded', 
            'message': f'Please wait {retry_after} seconds before running another check.',
            'retry_after': retry_after
        }), 429

    record_usage('blacklist')

    target = request.args.get('target', '').strip()
    if not target:
        return jsonify({'error': 'No target (domain or IP) provided'}), 400

    # Resolve to IP if domain
    ip = target
    is_ip = re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target)
    
    mx_ips = []
    if not is_ip:
        try:
            # Check MX records if it's a domain
            try:
                # Use Google DNS for MX lookup
                mx_resolver = dns.resolver.Resolver()
                mx_resolver.nameservers = ['8.8.8.8', '8.8.4.4']
                mx_answers = mx_resolver.resolve(target, 'MX')
                # The domain owner controls its MX set, so bound the work it can cause.
                preferred = sorted(mx_answers, key=lambda mx: mx.preference)[:BLACKLIST_MAX_MX_HOSTS]
                for mx in preferred:
                    if len(mx_ips) >= BLACKLIST_MAX_MX_ADDRESSES:
                        break
                    mx_host = str(mx.exchange).rstrip('.')
                    try:
                        # Only public addresses are checked: never reveal or forward internal ones.
                        mx_ip = public_ipv4(socket.gethostbyname(mx_host))
                        if mx_ip and mx_ip not in mx_ips: mx_ips.append(mx_ip)
                    except socket.gaierror as error:
                        logger.debug("MX hostname lookup failed: %s", error)
            except dns.exception.DNSException as error:
                logger.debug("MX lookup failed: %s", error)

            # Attempt 1: Default Resolver for main IP
            ip = public_ipv4(socket.gethostbyname(target))
        except (OSError, UnicodeError):
            ip = None
        if not ip:
            # Attempt 2: Google DNS Fallback. A private answer from the local resolver is
            # treated like no answer, so callers cannot tell internal names from unknown ones.
            try:
                resolver = dns.resolver.Resolver()
                resolver.nameservers = ['8.8.8.8', '8.8.4.4']
                ip = str(resolver.resolve(target, 'A')[0])
            except Exception:
                ip = None

    # The checker is public: refuse IP literals and names that resolve to non-public
    # addresses (container service names, LAN hosts, loopback), so it cannot be used to
    # map internal hosts or leak their addresses to the third-party DNSBLs.
    public_ip = public_ipv4(ip)
    if not public_ip:
        return jsonify({'error': 'Target must be or resolve to a public IPv4 address'}), 400
    ip = public_ip

    dnsbls = [
        "zen.spamhaus.org",
        "bl.spamcop.net",
        "dnsbl.sorbs.net",
        "b.barracudacentral.org",
        "all.spamrats.com",
        "psbl.surriel.com",
        "dnsbl-1.uceprotect.net",
        "dnsbl-2.uceprotect.net",
        "dnsbl-3.uceprotect.net",
        "ix.dnsbl.manitu.net",
        "bl.mailspike.net",
        "dnsbl.spfbl.net",
        "hostkarma.junkemailfilter.com",
        "ubl.unsubscore.com",
        "dnsbl.dronebl.org",
        "backscatter.surriel.com",
        "truncate.gbudb.net",
        "dnsbl.kjsl.com"
    ]

    deadline = time.monotonic() + BLACKLIST_DEADLINE
    resolver = dns.resolver.Resolver()

    def check_ip(ip_addr):
        ip_results = []
        reversed_ip = ".".join(ip_addr.split(".")[::-1])
        for bl in dnsbls:
            budget = deadline - time.monotonic()
            if budget <= 0:
                ip_results.append({'dnsbl': bl, 'status': 'error', 'details': 'Skipped: time budget exceeded'})
                continue
            query = f"{reversed_ip}.{bl}"
            try:
                resolver.timeout = resolver.lifetime = min(1.5, budget)
                answers = resolver.resolve(query, "A")
                ip_results.append({'dnsbl': bl, 'status': 'listed', 'details': str(answers[0])})
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                ip_results.append({'dnsbl': bl, 'status': 'clean', 'details': 'Not listed'})
            except dns.exception.DNSException:
                ip_results.append({'dnsbl': bl, 'status': 'error', 'details': 'Timeout/Error'})
        return ip_results

    # Check main target IP
    main_results = check_ip(ip)
    
    # Check MX IPs if any
    mx_reports = []
    for m_ip in mx_ips:
        if m_ip != ip: # Avoid duplicate work if domain A record points to same IP as MX
            mx_results = check_ip(m_ip)
            mx_reports.append({
                'ip': m_ip,
                'results': mx_results,
                'listed_count': len([r for r in mx_results if r['status'] == 'listed'])
            })

    return jsonify({
        'target': target,
        'resolved_ip': ip,
        'results': main_results,
        'listed_count': len([r for r in main_results if r['status'] == 'listed']),
        'mx_reports': mx_reports,
        'remaining_quota': remaining
    })

@app.route('/api/diagnostics/smtp-test', methods=['POST'])
@login_required
@csrf_protected
def api_smtp_test():
    # Rate Limiting: 5 per minute per IP
    allowed, retry_after, remaining = check_rate_limit('smtp-diag', 5)
    if not allowed:
        return jsonify({
            'error': 'Rate limit exceeded', 
            'message': f'Please wait {retry_after} seconds before running another test.',
            'retry_after': retry_after
        }), 429
    
    record_usage('smtp-diag')
    
    data = request.get_json(silent=True) or {}
    host = str(data.get('host') or CONFIG['SMTP_HOST'] or '').strip()
    try:
        port = int(data.get('port') or CONFIG['SMTP_PORT'])
    except (TypeError, ValueError):
        return jsonify({'error': 'Invalid SMTP port'}), 400
    
    if not host:
        return jsonify({'error': 'No host configured or provided'}), 400

    report = []
    transcript = []
    
    def add_row(status, name, info):
        report.append({'status': status, 'name': name, 'info': info})
    
    def log(msg, elapsed=None):
        entry = msg
        if elapsed is not None:
            entry += f" [{int(elapsed * 1000)} ms]"
        transcript.append(entry)

    start_time = time.time()
    sock = None
    try:
        resolved_ip, test_port = resolve_smtp_destination(
            host,
            port,
            allowed_hosts=CONFIG['SMTP_DIAGNOSTIC_ALLOWED_HOSTS'],
            allowed_ports=CONFIG['SMTP_DIAGNOSTIC_ALLOWED_PORTS'],
        )
        # 1. DNS Lookups
        target_ip = resolved_ip
        ptr = "Unknown"
        
        # Robust PTR lookup using dnspython
        try:
            rev_name = dns.reversename.from_address(target_ip)
            try:
                # Attempt 1: Default Resolver
                ptr_results = dns.resolver.resolve(rev_name, "PTR")
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout):
                # Attempt 2: Fallback to Google DNS (more reliable in some container/restricted environments)
                resolver = dns.resolver.Resolver()
                resolver.nameservers = ['8.8.8.8', '8.8.4.4']
                ptr_results = resolver.resolve(rev_name, "PTR")

            if ptr_results:
                ptr = str(ptr_results[0]).rstrip('.')
                add_row("OK", "SMTP Reverse DNS Mismatch", f"OK - {target_ip} resolves to {ptr}")
                add_row("OK", "SMTP Valid Hostname", "OK - Reverse DNS is a valid Hostname")
            else:
                raise LookupError("No PTR records found")
        except Exception:
            # Fallback to socket if dnspython fails completely
            try:
                ptr_res = socket.gethostbyaddr(target_ip)
                ptr = ptr_res[0]
                add_row("OK", "SMTP Reverse DNS Mismatch", f"OK - {target_ip} resolves to {ptr}")
                add_row("OK", "SMTP Valid Hostname", "OK - Reverse DNS is a valid Hostname")
            except socket.herror:
                add_row("Warning", "SMTP Reverse DNS Mismatch", f"Warning - Could not resolve PTR for {target_ip}")
                add_row("Warning", "SMTP Valid Hostname", "Reverse DNS lookup failed")

        # 2. Connection & Banner
        conn_start = time.time()
        # Handle SSL vs plain
        if test_port == 465:
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            sock = context.wrap_socket(
                socket.create_connection((resolved_ip, test_port), timeout=20),
                server_hostname=host,
            )
        else:
            sock = socket.create_connection((resolved_ip, test_port), timeout=20)
        sock.settimeout(10)
            
        conn_time = time.time() - conn_start
        
        log(f"Connecting to {resolved_ip} on port {test_port}")
        # Read Banner
        banner_raw = sock.recv(1024).decode(errors='ignore').strip()
        log(banner_raw, conn_time)
        
        banner_match = ptr.lower() in banner_raw.lower()
        if banner_match:
            add_row("OK", "SMTP Banner Check", "OK - Reverse DNS matches SMTP Banner")
        else:
            add_row("Warning", "SMTP Banner Check", f"Banner does not match PTR ({ptr})")
            
        add_row("OK", "SMTP Connection Time", f"{conn_time:.3f} seconds - Good on Connection time")

        # 3. EHLO
        ehlo_start = time.time()
        sock.send(f"EHLO {socket.gethostname()}\r\n".encode())
        ehlo_resp = sock.recv(1024).decode(errors='ignore').strip()
        ehlo_time = time.time() - ehlo_start
        log(f"EHLO {socket.gethostname()}")
        log(ehlo_resp, ehlo_time)

        # 4. TLS Check
        has_tls = "STARTTLS" in ehlo_resp or test_port == 465
        add_row("OK" if has_tls else "Warning", "SMTP TLS", "OK - Supports TLS." if has_tls else "TLS not detected in EHLO")

        # 5. Open Relay Test (Attempting to mail to external without auth)
        relay_start = time.time()
        sock.send(b"MAIL FROM:<test@maildt.internal>\r\n")
        mfrom_resp = sock.recv(1024).decode(errors='ignore').strip()
        log("MAIL FROM:<test@maildt.internal>")
        log(mfrom_resp, time.time() - relay_start)
        
        rcpt_start = time.time()
        sock.send(f"RCPT TO:<{CONFIG['IMAP_USER']}>\r\n".encode())
        rcpt_resp = sock.recv(1024).decode(errors='ignore').strip()
        log(f"RCPT TO:<{CONFIG['IMAP_USER']}>")
        rcpt_time = time.time() - rcpt_start
        log(rcpt_resp, rcpt_time)
        
        # If it's a 5xx error, it's NOT an open relay (which is good)
        is_open = rcpt_resp.startswith('250')
        add_row("OK" if not is_open else "Danger", "SMTP Open Relay", "OK - Not an open relay." if not is_open else "DANGER - Server accepted relay without auth")
        
        trans_time = time.time() - ehlo_start
        add_row("OK", "SMTP Transaction Time", f"{trans_time:.3f} seconds - Good on Transaction Time")
        
        sock.send(b"QUIT\r\n")
    except SMTPDestinationError as e:
        logger.info("SMTP diagnostic destination rejected: %s", e)
        return jsonify({'error': SMTP_DESTINATION_REJECTED}), 400
    except Exception as e:
        logger.warning("SMTP diagnostic failed (%s)", type(e).__name__)
        log("Error: connection or protocol check failed")
        add_row("Danger", "Connection", "Connection or protocol check failed")
    finally:
        if sock is not None:
            sock.close()

    return jsonify({
        'report': report,
        'transcript': transcript,
        'overall_time': int((time.time() - start_time) * 1000),
        'remaining_quota': remaining
    })

# Mail tester IDs are generated server-side and bound to the requesting browser session.
MAIL_TESTS_PER_SESSION = 5
MAX_ACTIVE_MAIL_TESTS = 100

@app.route('/api/mail-tester/check/<test_id>', methods=['POST'])
@csrf_protected
def api_mail_tester_check(test_id):
    if test_id not in session.get('mail_tests', []):
        return jsonify({'error': 'Unknown test ID'}), 404
    # The UI polls every 3 seconds; allow some headroom for several open tabs.
    allowed, retry_after, _ = check_rate_limit('mail-tester-check', 60)
    if not allowed:
        return jsonify({'error': 'Rate limit exceeded', 'retry_after': retry_after}), 429

    session_db = Session()
    try:
        test = session_db.query(MailTest).filter_by(test_id=test_id).first()
        if test:
            # Prepare data to return
            result = {
                'found': True,
                'subject': test.subject,
                'sender': test.sender,
                'received_at': test.received_at.isoformat(),
                'spf': test.spf_status,
                'dkim': test.dkim_status,
                'dmarc': test.dmarc_status,
                'headers': test.headers,
                'body': test.body,
                'spam_report': json.loads(test.spam_report) if test.spam_report else []
            }
            
            # If found, we can remove from active tracking
            session_db.query(ActiveTestSignal).filter_by(test_id=test_id).delete()
            
            # Remove from database so it's only "received" once
            session_db.delete(test)
            session_db.commit()
            session['mail_tests'] = [t for t in session.get('mail_tests', []) if t != test_id]
            
            return jsonify(result)
        return jsonify({'found': False})
    finally:
        session_db.close()

@app.route('/api/mail-tester/start', methods=['POST'])
@csrf_protected
def api_mail_tester_start():
    allowed, retry_after, _ = check_rate_limit('mail-tester-start', 5)
    if not allowed:
        return jsonify({
            'error': 'Rate limit exceeded',
            'message': f'Please wait {retry_after} seconds before starting another test.',
            'retry_after': retry_after
        }), 429

    test_id = secrets.token_urlsafe(16)
    session_db = Session()
    try:
        # Use database to signal active tests across workers
        cutoff = utc_now() - datetime.timedelta(minutes=10)
        active = session_db.query(ActiveTestSignal).filter(ActiveTestSignal.created_at >= cutoff).count()
        if active >= MAX_ACTIVE_MAIL_TESTS:
            return jsonify({'error': 'Too many active tests. Please try again in a few minutes.'}), 503
        session_db.add(ActiveTestSignal(test_id=test_id))
        session_db.commit()
    except Exception as e:
        logger.error("Failed to start active test signal (%s)", type(e).__name__)
        session_db.rollback()
        return jsonify({'error': 'Failed to start test'}), 500
    finally:
        session_db.close()

    session['mail_tests'] = (session.get('mail_tests', []) + [test_id])[-MAIL_TESTS_PER_SESSION:]
    record_usage('mail-tester')
    logger.info("Fast polling signal recorded for a new mail test")
    return jsonify({'status': 'started', 'test_id': test_id})



# A probe interval below 30 s would flood the monitored mailbox; the UI uses the same floor.
SEND_INTERVAL_RANGE = (30, 30 * 86400)
ALERT_THRESHOLD_RANGE = (10, 7 * 86400)
INVALID_RECIPIENT_TIMING = (
    f'send_interval must be {SEND_INTERVAL_RANGE[0]}-{SEND_INTERVAL_RANGE[1]} seconds and '
    f'alert_threshold {ALERT_THRESHOLD_RANGE[0]}-{ALERT_THRESHOLD_RANGE[1]} seconds'
)

@app.route('/api/recipients', methods=['GET', 'POST'])
@login_required
@csrf_protected
def api_recipients():
    session = Session()
    try:
        if request.method == 'GET':
            recipients = session.query(Recipient).all()
            return jsonify([{
                'id': r.id, 
                'email': r.email, 
                'active': r.active,
                'send_interval': r.send_interval,
                'alert_threshold': r.alert_threshold,
                'email_alerts_enabled': r.email_alerts_enabled,
                'discord_alerts_enabled': r.discord_alerts_enabled,
                'webhook_alerts_enabled': r.webhook_alerts_enabled
            } for r in recipients])
            
        elif request.method == 'POST':
            data = request.get_json(silent=True)
            if not isinstance(data, dict):
                return jsonify({'error': 'Email required'}), 400
            address = valid_email(data.get('email'))
            if not address:
                return jsonify({'error': 'A valid email address is required'}), 400
            send_interval = bounded_int(data.get('send_interval', 3600), *SEND_INTERVAL_RANGE)
            alert_threshold = bounded_int(data.get('alert_threshold', 300), *ALERT_THRESHOLD_RANGE)
            if send_interval is None or alert_threshold is None:
                return jsonify({'error': INVALID_RECIPIENT_TIMING}), 400

            existing = session.query(Recipient).filter_by(email=address).first()
            if existing:
                return jsonify({'error': 'Recipient already exists'}), 400
                
            new_r = Recipient(
                email=address,
                active=True,
                send_interval=send_interval,
                alert_threshold=alert_threshold,
                email_alerts_enabled=bool(data.get('email_alerts_enabled', True)),
                discord_alerts_enabled=bool(data.get('discord_alerts_enabled', True)),
                webhook_alerts_enabled=bool(data.get('webhook_alerts_enabled', True))
            )
            session.add(new_r)
            session.commit()
            return jsonify({'message': 'Added', 'id': new_r.id})
            
    except Exception as e:
        logger.error("Recipient creation failed (%s)", type(e).__name__)
        return jsonify({'error': 'Recipient creation failed'}), 500
    finally:
        session.close()

@app.route('/api/recipients/<int:r_id>', methods=['DELETE'])
@login_required
@csrf_protected
def delete_recipient(r_id):
    session = Session()
    try:
        r = session.get(Recipient, r_id)
        if r:
            # We no longer delete associated probe history to keep metrics persistent
            # Delete the recipient
            session.delete(r)
            session.commit()
            return jsonify({'message': 'Deleted (History preserved for metrics)'})
        return jsonify({'error': 'Not found'}), 404
    finally:
        session.close()

@app.route('/api/recipients/<int:r_id>', methods=['PUT'])
@login_required
@csrf_protected
def update_recipient(r_id):
    session = Session()
    try:
        r = session.get(Recipient, r_id)
        if not r:
            return jsonify({'error': 'Not found'}), 404
        
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'error': 'JSON object required'}), 400
        send_interval = bounded_int(data.get('send_interval', 3600), *SEND_INTERVAL_RANGE)
        alert_threshold = bounded_int(data.get('alert_threshold', 300), *ALERT_THRESHOLD_RANGE)
        if send_interval is None or alert_threshold is None:
            return jsonify({'error': INVALID_RECIPIENT_TIMING}), 400
        if 'send_interval' in data:
            r.send_interval = send_interval
            # If the interval was shortened, adjust next_send_at so it happens sooner
            # We set it to now + new_interval, or just now if it was long ago
            now = utc_now()
            r.next_send_at = now + datetime.timedelta(seconds=r.send_interval)
            logger.info(f"Updated interval for {r.email} to {r.send_interval}s. Next send at: {r.next_send_at}")
        if 'alert_threshold' in data:
            r.alert_threshold = alert_threshold
        if 'active' in data:
            r.active = bool(data['active'])
        if 'email_alerts_enabled' in data:
            r.email_alerts_enabled = bool(data['email_alerts_enabled'])
        if 'discord_alerts_enabled' in data:
            r.discord_alerts_enabled = bool(data['discord_alerts_enabled'])
        if 'webhook_alerts_enabled' in data:
            r.webhook_alerts_enabled = bool(data['webhook_alerts_enabled'])
            
        session.commit()
        return jsonify({'message': 'Updated'})
    except Exception as e:
        logger.error("Recipient update failed (%s)", type(e).__name__)
        return jsonify({'error': 'Recipient update failed'}), 500
    finally:
        session.close()

MAX_ICON_BYTES = 512 * 1024
INVALID_WIDGET_URL = 'URL must be an absolute http:// or https:// link'
SMTP_DESTINATION_REJECTED = 'SMTP destination rejected: use an allowlisted public host and port'

def save_widget_icon(file):
    """Stores an uploaded raster icon under a server-chosen name.

    Returns (url_path, None) on success or (None, user-facing error message).
    Errors are returned, not raised, so no exception text reaches the client.
    """
    data = file.read(MAX_ICON_BYTES + 1)
    if len(data) > MAX_ICON_BYTES:
        return None, 'Icon must be at most 512 KB'
    # The extension (and therefore the served Content-Type) comes from the magic bytes,
    # never from the client-supplied filename, so HTML/SVG payloads are rejected.
    ext = detect_image_type(data)
    if ext is None:
        return None, 'Icon must be a PNG, JPEG, GIF, WebP or ICO image'
    filename = f"{uuid.uuid4().hex}.{ext}"
    with open(os.path.join(UPLOAD_FOLDER, filename), 'wb') as fh:
        fh.write(data)
    return f"/custom_icons/{filename}", None

@app.route('/api/widgets', methods=['GET', 'POST'])
@login_required
@csrf_protected
def api_widgets():
    session_db = Session()
    try:
        if request.method == 'GET':
            widgets = session_db.query(CustomWidget).order_by(CustomWidget.order).all()
            return jsonify([{
                'id': w.id, 'title': w.title, 'url': w.url, 'icon': w.icon, 'image_path': w.image_path, 'color': w.color, 'size': w.size, 'order': w.order
            } for w in widgets])
        
        elif request.method == 'POST':
            # Handle multipart form data
            title = request.form.get('title')
            raw_url = request.form.get('url')
            icon = request.form.get('icon', 'fa-link')
            if not icon: icon = 'fa-link' # Fallback
            color = safe_widget_color(request.form.get('color'), '#8a2be2')
            size = request.form.get('size', 'small')
            is_private = request.form.get('is_private', 'false').lower() == 'true'
            
            if not title or not raw_url:
                return jsonify({'error': 'Title and URL required'}), 400
            field_error = widget_field_error(title, icon, size)
            if field_error:
                return jsonify({'error': field_error}), 400
            url = safe_widget_url(raw_url)
            if not url:
                return jsonify({'error': INVALID_WIDGET_URL}), 400

            image_path = None
            if 'icon_file' in request.files:
                file = request.files['icon_file']
                if file and file.filename:
                    image_path, icon_error = save_widget_icon(file)
                    if icon_error:
                        return jsonify({'error': icon_error}), 400

            new_w = CustomWidget(
                title=title,
                url=url,
                icon=icon,
                image_path=image_path,
                is_private=is_private,
                color=color,
                size=size,
                order=0
            )
            session_db.add(new_w)
            session_db.commit()
            return jsonify({'message': 'Widget added', 'id': new_w.id})
    finally:
        session_db.close()

@app.route('/custom_icons/<filename>')
def serve_custom_icon(filename):
    if not is_authenticated():
        # A known file URL is not sufficient to read private or orphaned icons.
        with Session() as session_db:
            public = session_db.query(CustomWidget.id).filter_by(
                image_path=f'/custom_icons/{filename}', is_private=False,
            ).first()
        if public is None:
            abort(404)
    ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
    mimetype = WIDGET_ICON_TYPES.get('jpg' if ext == 'jpeg' else ext)
    if mimetype:
        response = send_from_directory(UPLOAD_FOLDER, filename, mimetype=mimetype)
    else:
        # Uploads that predate type validation are downloaded, never rendered inline.
        response = send_from_directory(
            UPLOAD_FOLDER, filename, mimetype='application/octet-stream', as_attachment=True
        )
    response.headers['Content-Security-Policy'] = "default-src 'none'; sandbox"
    return response

MAX_WIDGETS_REORDER = 500

@app.route('/api/widgets/reorder', methods=['POST'])
@login_required
@csrf_protected
def api_widgets_reorder():
    session_db = Session()
    try:
        payload = request.get_json(silent=True)
        order_list = payload.get('order') if isinstance(payload, dict) else None
        if not isinstance(order_list, list) or len(order_list) > MAX_WIDGETS_REORDER:
            return jsonify({'error': 'order must be a list of widget IDs'}), 400
        # The page sends the IDs as data-attribute strings.
        order_list = [bounded_int(w_id, 1, 2**31 - 1) for w_id in order_list]
        if None in order_list:
            return jsonify({'error': 'order must be a list of widget IDs'}), 400
        for index, w_id in enumerate(order_list):
            widget = session_db.get(CustomWidget, w_id)
            if widget:
                widget.order = index
        session_db.commit()
        return jsonify({'message': 'Order updated'})
    except Exception as e:
        logger.error("Widget reorder failed (%s)", type(e).__name__)
        return jsonify({'error': 'Widget reorder failed'}), 500
    finally:
        session_db.close()

@app.route('/api/widgets/<int:w_id>', methods=['POST', 'PUT', 'DELETE'])
@login_required
@csrf_protected
def api_widget_detail(w_id):
    session_db = Session()
    try:
        widget = session_db.get(CustomWidget, w_id)
        if not widget:
            return jsonify({'error': 'Not found'}), 404
        
        if request.method == 'DELETE':
            # Delete associated icon file if it exists
            if widget.image_path:
                try:
                    # Strip the leading slash from the path stored in DB
                    file_path = os.path.join(UPLOAD_FOLDER, os.path.basename(widget.image_path))
                    if os.path.exists(file_path):
                        os.remove(file_path)
                except Exception as e:
                    logger.error("Failed to delete icon file (%s)", type(e).__name__)

            session_db.delete(widget)
            session_db.commit()
            return jsonify({'message': 'Deleted'})
        
        elif request.method == 'PUT' or (request.method == 'POST' and request.form.get('_method') == 'PUT'):
            # Support both JSON and multipart for updates
            if request.is_json:
                data = request.get_json(silent=True)
                if not isinstance(data, dict):
                    return jsonify({'error': 'JSON object required'}), 400
                is_private = data.get('is_private', widget.is_private)
                order = bounded_int(data.get('order', widget.order or 0), 0, MAX_WIDGETS_REORDER)
                if not isinstance(is_private, bool) or order is None:
                    return jsonify({'error': 'is_private must be a boolean and order a small non-negative integer'}), 400
                if 'url' in data:
                    url = safe_widget_url(data.get('url'))
                    if not url:
                        return jsonify({'error': INVALID_WIDGET_URL}), 400
                    widget.url = url
                widget.title = data.get('title', widget.title)
                widget.icon = data.get('icon', widget.icon)
                widget.color = safe_widget_color(data.get('color'), widget.color)
                widget.size = data.get('size', widget.size)
                widget.is_private = is_private
                widget.order = order
            else:
                if 'url' in request.form:
                    url = safe_widget_url(request.form.get('url'))
                    if not url:
                        return jsonify({'error': INVALID_WIDGET_URL}), 400
                    widget.url = url
                widget.title = request.form.get('title', widget.title)
                widget.icon = request.form.get('icon', widget.icon)
                widget.color = safe_widget_color(request.form.get('color'), widget.color)
                widget.size = request.form.get('size', widget.size)
                if 'is_private' in request.form:
                    widget.is_private = request.form.get('is_private').lower() == 'true'
                

            field_error = widget_field_error(widget.title, widget.icon, widget.size)
            if field_error:
                session_db.rollback()
                return jsonify({'error': field_error}), 400
            # Stored only after validation so a rejected update leaves no orphaned file.
            file = request.files.get('icon_file')
            if file and file.filename:
                image_path, icon_error = save_widget_icon(file)
                if icon_error:
                    session_db.rollback()
                    return jsonify({'error': icon_error}), 400
                widget.image_path = image_path
            session_db.commit()
            return jsonify({'message': 'Updated'})
    finally:
        session_db.close()

@app.route('/api/stats/overview')
def api_stats_overview():
    now = utc_now()
    is_logged_in = is_authenticated()
    
    # Return cached data if it's less than 120 seconds old (only for public users)
    if not is_logged_in and STATS_CACHE['data'] and STATS_CACHE['timestamp']:
        if (now - STATS_CACHE['timestamp']).total_seconds() < 120:
            return jsonify(STATS_CACHE['data'])

    session_db = Session()
    try:
        hour_ago = now - datetime.timedelta(hours=1)
        day_ago = now - datetime.timedelta(days=1)

        def get_timeframe_stats(since=None):
            if since:
                # Use MetricEvent for time-windowed stats
                counts = {}
                types = ['sent', 'received', 'mail-tester', 'smtp-diag', 'blacklist', 'decode-spam', 'send_failure', 'alert_sent', 'spf_fail', 'dkim_fail', 'dmarc_fail']
                for t in types:
                    key = t.replace('-', '_')
                    counts[key] = session_db.query(MetricEvent).filter(
                        MetricEvent.event_type == t,
                        MetricEvent.timestamp >= since
                    ).count()
                
                # Calculate Avg RTT from Probes
                latency_q = session_db.query(EmailProbe).filter(
                    EmailProbe.status == 'RECEIVED',
                    EmailProbe.received_at >= since
                )
                avg_rtt = 0
                if latency_q.count() > 0:
                    total_lat = sum([(p.received_at - p.sent_at).total_seconds() for p in latency_q.all()])
                    avg_rtt = round(total_lat / latency_q.count(), 2)
                counts['avg_rtt'] = avg_rtt
                return counts
            else:
                # Use GlobalCounter for absolute Totals
                def get_global(name):
                    c = session_db.query(GlobalCounter).filter_by(counter_name=name).first()
                    return c.count if c else 0
                
                return {
                    'sent': get_global('mail_sent'),
                    'received': get_global('mail_received'),
                    'mail_tester': get_global('mail-tester'),
                    'smtp_diag': get_global('smtp-diag'),
                    'blacklist': get_global('blacklist'),
                    'decode_spam': get_global('decode-spam'),
                    'send_failure': get_global('send_failure'),
                    'alert_sent': get_global('alert_sent'),
                    'spf_fail': get_global('spf_fail'),
                    'dkim_fail': get_global('dkim_fail'),
                    'dmarc_fail': get_global('dmarc_fail'),
                    'avg_rtt': 0 # Not tracked globally
                }

        h_stats = get_timeframe_stats(hour_ago)
        d_stats = get_timeframe_stats(day_ago)
        a_stats = get_timeframe_stats()

        # Success Rate calculation
        for s in [h_stats, d_stats, a_stats]:
            s['success_rate'] = round((s['received'] / s['sent'] * 100), 1) if s['sent'] > 0 else 100.0

        STATS_CACHE['data'] = {
            'hour': h_stats,
            'day': d_stats,
            'alltime': a_stats
        }
        STATS_CACHE['timestamp'] = now

        return jsonify(STATS_CACHE['data'])
    finally:
        session_db.close()

def public_api_limited():
    """429 response once an anonymous caller exceeds the dashboard polling budget."""
    # Generous for a human reloading the dashboard, tight enough to stop scraping.
    allowed, retry_after, _ = check_rate_limit('public-stats', 120)
    if allowed:
        return None
    return jsonify({'error': 'Rate limit exceeded', 'retry_after': retry_after}), 429

@app.route('/api/stats')
def api_stats():
    """Returns the latest probe for each ACTIVE recipient."""
    is_logged_in = is_authenticated()
    limited = None if is_logged_in else public_api_limited()
    if limited:
        return limited
    session_db = Session()
    try:
        # 1. Get list of all currently existing recipient emails
        active_recipient_emails = [r.email for r in session_db.query(Recipient).all()]
        
        if not active_recipient_emails:
            return jsonify([])

        # 2. Subquery to find the latest probe ID for each recipient
        from sqlalchemy import func
        subq = session_db.query(
            EmailProbe.recipient_email,
            func.max(EmailProbe.sent_at).label('max_sent_at')
        ).filter(EmailProbe.recipient_email.in_(active_recipient_emails)).group_by(EmailProbe.recipient_email).subquery()
        
        # 3. Join to get full details
        latest_probes = session_db.query(EmailProbe).join(
            subq,
            (EmailProbe.recipient_email == subq.c.recipient_email) & 
            (EmailProbe.sent_at == subq.c.max_sent_at)
        ).all()
        
        data = []
        for p in latest_probes:
            email_display = p.recipient_email if is_logged_in else mask_email(p.recipient_email)
            data.append({
                'guid': p.guid,
                'sent_at': p.sent_at.isoformat() if p.sent_at else None,
                'received_at': p.received_at.isoformat() if p.received_at else None,
                'latency': round(p.latency, 2),
                'status': p.status,
                'recipient': email_display,
                'alert_threshold': p.alert_threshold,
                'spf': p.spf_status,
                'dkim': p.dkim_status,
                'dmarc': p.dmarc_status
            })
        
        return jsonify(data)
    finally:
        session_db.close()

MAX_HISTORY_LIMIT = 500

@app.route('/api/history')
def api_history():
    """Returns history, optionally filtered by recipient."""
    is_logged_in = is_authenticated()
    limited = None if is_logged_in else public_api_limited()
    if limited:
        return limited
    session_db = Session()
    try:
        limit = min(max(request.args.get('limit', 100, type=int), 1), MAX_HISTORY_LIMIT)
        recipient = request.args.get('recipient')
        
        query = session_db.query(EmailProbe)
        if recipient and is_logged_in:
            query = query.filter_by(recipient_email=recipient)
        elif recipient:
            # Anonymous callers only see masked addresses, so they may filter by the
            # masked form but cannot confirm whether a full address is monitored.
            matches = [
                email for (email,) in session_db.query(EmailProbe.recipient_email).distinct()
                if mask_email(email) == recipient
            ]
            query = query.filter(EmailProbe.recipient_email.in_(matches))
            
        recent = query.order_by(desc(EmailProbe.sent_at)).limit(limit).all()
        
        data = []
        for p in recent:
            email_display = p.recipient_email if is_logged_in else mask_email(p.recipient_email)
            data.append({
                'guid': p.guid,
                'sent_at': p.sent_at.isoformat() if p.sent_at else None,
                'received_at': p.received_at.isoformat() if p.received_at else None,
                'latency': round(p.latency, 2),
                'status': p.status,
                'recipient': email_display,
                'alert_threshold': p.alert_threshold,
                'spf': p.spf_status,
                'dkim': p.dkim_status,
                'dmarc': p.dmarc_status
            })
        
        return jsonify(data)
    finally:
        session_db.close()

def cleanup_old_probes():
    """Deletes probes after 7 days, metrics after 30, mail tests and rate-limit hits after 1."""
    session_db = Session()
    try:
        # 1. Clean Probes (7 days)
        cutoff_probes = utc_now() - datetime.timedelta(days=7)
        deleted_probes = session_db.query(EmailProbe).filter(EmailProbe.sent_at < cutoff_probes).delete()
        
        # 2. Clean Metric Events (30 days) - keep longer for Day stats
        cutoff_metrics = utc_now() - datetime.timedelta(days=30)
        deleted_metrics = session_db.query(MetricEvent).filter(MetricEvent.timestamp < cutoff_metrics).delete()

        # 3. Uncollected mail tests hold full message text, and rate-limit rows hold
        # client IPs; neither is needed after a day.
        cutoff_day = utc_now() - datetime.timedelta(days=1)
        session_db.query(MailTest).filter(MailTest.received_at < cutoff_day).delete()
        session_db.query(RateLimitEvent).filter(RateLimitEvent.created_at < cutoff_day).delete()

        session_db.commit()
        if deleted_probes > 0 or deleted_metrics > 0:
            logger.info(f"Cleanup: Deleted {deleted_probes} probes and {deleted_metrics} metric events.")
    except Exception as e:
        logger.error("Cleanup failed (%s)", type(e).__name__)
        session_db.rollback()
    finally:
        session_db.close()

# --- Main Entry ---
if __name__ == '__main__':
    # Ensure migrations run when executed directly
    run_migrations()
    app.run(host='0.0.0.0', port=5000, debug=False)  # nosec
