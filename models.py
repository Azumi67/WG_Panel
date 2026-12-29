from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timedelta
from sqlalchemy import BigInteger, Column, Integer, String, Boolean, DateTime, Text
from passlib.context import CryptContext
from panel_core.field_encryption import EncryptedWireGuardKey, EncryptedCredential, set_token_digest
from sqlalchemy import event
pwd_ctx = CryptContext(
    schemes=["pbkdf2_sha256", "bcrypt_sha256", "bcrypt"],
    deprecated="auto",
    pbkdf2_sha256__default_rounds=600000,
    pbkdf2_sha256__min_rounds=600000
)

db = SQLAlchemy()

class InterfaceConfig(db.Model):
    id          = db.Column(db.Integer, primary_key=True)
    name        = db.Column(db.String(64), unique=True, nullable=False)
    path        = db.Column(db.String(256), nullable=False)
    address     = db.Column(db.String(64), nullable=False)
    listen_port = db.Column(db.Integer, nullable=False)
    endpoint_host = db.Column(db.String(255))
    endpoint_port = db.Column(db.Integer)
    private_key = db.Column(EncryptedWireGuardKey('interface_config'), nullable=False)
    public_key  = db.Column(db.String(128))
    mtu         = db.Column(db.Integer)
    dns         = db.Column(db.String(128))
    post_up     = db.Column(db.Text)
    post_down   = db.Column(db.Text)
    remote_awg  = db.Column(db.Text)
    peers       = db.relationship('Peer', backref='iface', lazy=True)
    node_id = db.Column(db.Integer, db.ForeignKey('node.id'), nullable=True)
    node    = db.relationship('Node', backref='interfaces', lazy=True)

class Peer(db.Model):
    qos_down=db.Column(db.Integer,nullable=False,default=0,server_default='0')
    qos_up=db.Column(db.Integer,nullable=False,default=0,server_default='0')
    __table_args__ = (
        db.UniqueConstraint('iface_id', 'address_host', name='uq_peer_iface_address_host'),
    )

    id                   = db.Column(db.Integer, primary_key=True)
    iface_id             = db.Column(db.Integer, db.ForeignKey('interface_config.id'), nullable=False)
    name                 = db.Column(db.String(64), nullable=False)
    public_key           = db.Column(db.String(128), nullable=False)
    private_key          = db.Column(EncryptedWireGuardKey('peer'), nullable=False)
    address              = db.Column(db.String(64), nullable=False)
    address_host         = db.Column(db.String(64), index=True)
    allowed_ips          = db.Column(db.String(256))
    endpoint             = db.Column(db.String(128))
    peer_endpoint        = db.Column(db.String(128))
    awg_client_options   = db.Column(db.Text)
    persistent_keepalive = db.Column(db.Integer)
    mtu                  = db.Column(db.Integer)
    dns                  = db.Column(db.String(128))
    status               = db.Column(db.String(16), default='offline')

    data_limit_value     = db.Column(db.BigInteger)   
    data_limit_unit      = db.Column(db.String(2))    
    bytes_offset         = db.Column(db.BigInteger, default=0)
    remote_counter_epoch = db.Column(db.String(32))

    time_limit_days      = db.Column(db.Float,default=0,)   
    start_on_first_use   = db.Column(db.Boolean, default=False)
    first_used_at        = db.Column(db.DateTime)    
    timer_started_at     = db.Column(db.DateTime)
    expires_at           = db.Column(db.DateTime)    

    unlimited            = db.Column(db.Boolean, default=False)

    phone_number         = db.Column(db.String(32))
    telegram_id          = db.Column(db.String(64))

    events               = db.relationship('PeerEvent', backref='peer', lazy=True, cascade="all, delete-orphan")
    created_at = db.Column(
    db.DateTime,
    default=datetime.utcnow,
    nullable=False,
    )
    used_bytes_total = db.Column(BigInteger, default=0)

    def limit_bytes(self):
        if not self.data_limit_value or self.unlimited:
            return None
        mult = 1024**2 if (self.data_limit_unit or 'Mi') == 'Mi' else 1024**3
        return int(self.data_limit_value) * mult

class PeerEvent(db.Model):
    id        = db.Column(db.Integer, primary_key=True)
    peer_id   = db.Column(db.Integer, db.ForeignKey('peer.id'), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    event     = db.Column(db.String(32), nullable=False)
    details   = db.Column(db.Text)

class ShortLink(db.Model):
    __tablename__ = "short_link"

    id = db.Column(db.Integer, primary_key=True)

    token = db.Column(EncryptedCredential("short_link.token"), unique=True, nullable=False, index=True)
    token_digest = db.Column(db.String(64))

    peer_id = db.Column(
        db.Integer,
        db.ForeignKey("peer.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    created_at = db.Column(
    db.DateTime,
    default=datetime.utcnow,
    nullable=False,)
    last_used_at = db.Column(db.DateTime)

    peer = db.relationship("Peer", backref=db.backref("short_links", cascade="all, delete-orphan"))

class Node(db.Model):
    id       = db.Column(db.Integer, primary_key=True)
    name     = db.Column(db.String(64), unique=True, nullable=False)
    base_url = db.Column(db.String(256), nullable=False) 
    api_key  = db.Column(EncryptedCredential("node.api_key"), nullable=False)  
    enabled  = db.Column(db.Boolean, default=True)
    last_seen = db.Column(db.DateTime)


class Subscription(db.Model):
    qos_down=db.Column(db.Integer,nullable=False,default=0,server_default='0')
    qos_up=db.Column(db.Integer,nullable=False,default=0,server_default='0')
    id                   = db.Column(db.Integer, primary_key=True)
    name                 = db.Column(db.String(96), nullable=False)
    token                = db.Column(EncryptedCredential("subscription.token"), unique=True, nullable=False)
    token_digest         = db.Column(db.String(64))
    note                 = db.Column(db.String(256))
    data_limit_value     = db.Column(db.BigInteger, default=0)
    data_limit_unit      = db.Column(db.String(2), default='Gi')
    time_limit_days      = db.Column(db.Float, default=0)
    start_on_first_use   = db.Column(db.Boolean, default=False)
    first_used_at        = db.Column(db.DateTime)
    timer_started_at     = db.Column(db.DateTime)
    expires_at           = db.Column(db.DateTime)
    unlimited            = db.Column(db.Boolean, default=False)
    phone_number         = db.Column(db.String(32))
    telegram_id          = db.Column(db.String(64))
    created_at = db.Column(
    db.DateTime,
    default=datetime.utcnow,
    nullable=False,
    )
    enabled              = db.Column(db.Boolean, default=True)

    links = db.relationship('SubscriptionPeer', backref='subscription', lazy=True, cascade='all, delete-orphan')

    def limit_bytes(self):
        if not self.data_limit_value or self.unlimited:
            return None
        mult = 1024**2 if (self.data_limit_unit or 'Mi') == 'Mi' else 1024**3
        return int(self.data_limit_value) * mult

class SubscriptionPeer(db.Model):
    id              = db.Column(db.Integer, primary_key=True)
    subscription_id = db.Column(db.Integer, db.ForeignKey('subscription.id'), nullable=False, index=True)
    peer_id         = db.Column(db.Integer, db.ForeignKey('peer.id'), nullable=False, index=True)
    owned           = db.Column(db.Boolean, default=False, nullable=False, server_default='0')
    location_label  = db.Column(db.String(128))
    country_code    = db.Column(db.String(2))
    flag            = db.Column(db.String(8))
    sort_order      = db.Column(db.Integer, default=0)
    peer            = db.relationship('Peer', backref=db.backref('subscription_links', lazy=True, cascade='all, delete-orphan'))

class AdminLog(db.Model):
    id              = db.Column(db.Integer, primary_key=True)
    at              = db.Column(db.DateTime, default=datetime.utcnow)
    admin_id        = db.Column(db.String(64))    
    admin_username  = db.Column(db.String(128))   
    ip              = db.Column(db.String(64))    
    action          = db.Column(db.String(64))    
    details         = db.Column(db.Text)          

class AdminAccount(db.Model):
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    totp_secret   = db.Column(EncryptedCredential("admin_account.totp_secret"))
    twofa_enabled = db.Column(db.Boolean, default=False)
    recovery_codes = db.Column(db.Text)
    last_totp_counter = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    session_revision = db.Column(db.Integer, nullable=False, default=0, server_default="0")

    @staticmethod
    def hash_pw(password: str) -> str:
        password = (password or "").strip()
        return pwd_ctx.hash(password)

    def upgraded_password_hash(self, password: str):
        """Called only after password verification; do not migrate ambiguous legacy bcrypt inputs."""
        password = (password or '').strip()
        if self.password_hash.startswith(('$2a$', '$2b$', '$2y$')) and len(password.encode('utf-8')) > 72:
            return None
        if pwd_ctx.needs_update(self.password_hash):
            return self.hash_pw(password)
        return None

    def verify_pw(self, password: str) -> bool:
        password = (password or "").strip()
        try:
            return pwd_ctx.verify(password, self.password_hash)
        except (ValueError, TypeError):
            return False
    
class Admin2FA(db.Model):
    __tablename__ = 'admin_twofa'
    id = Column(Integer, primary_key=True)
    username = Column(String(190), unique=True, index=True, nullable=False)
    secret_enc = Column(Text, nullable=True)         
    enabled = Column(Boolean, default=False, nullable=False)
    recovery_hashes = Column(Text, nullable=True)     
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


for _portal_model in (ShortLink, Subscription):
    event.listen(_portal_model.token, "set", set_token_digest, retval=True)
    db.Index(f"uq_{_portal_model.__tablename__}_token_digest", _portal_model.token_digest, unique=True)
