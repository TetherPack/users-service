import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import (Column, DateTime, ForeignKey, Integer, String, UniqueConstraint, create_engine, or_, text)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, declarative_base, relationship, sessionmaker

# --- auth configuration ---
# JWT_SECRET must be set (in Kubernetes: from a Secret). Without it we refuse to start,
# so the service can never run with a guessable signing key.
JWT_SECRET = os.getenv("JWT_SECRET")
if not JWT_SECRET:
    raise RuntimeError("JWT_SECRET environment variable is required")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "60"))

ph = PasswordHasher()
# Used when the username doesn't exist, so a login attempt takes about the same
# time whether or not the user exists.
DUMMY_HASH = ph.hash("dummy-password-for-timing")

# --- database connection ---
# Kubernetes (Helm) passes one DATABASE_URL. The separate DB_* variables are
# kept so the docker-compose file keeps working.
url = os.getenv("DATABASE_URL") or (
    f"mysql+pymysql://{os.getenv('DB_USER')}:{os.getenv('DB_PASS')}"
    f"@{os.getenv('DB_HOST')}:{os.getenv('DB_PORT', '3306')}/{os.getenv('DB_NAME')}"
)
engine = create_engine(url, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()


# --- tables ---
class Game(Base):
    __tablename__ = "games"
    game_id = Column(Integer, primary_key=True)
    game_name = Column(String(100), unique=True, nullable=False)
    game_created_at = Column(DateTime, default=datetime.utcnow)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("game_id", "user_name", name="uq_users_game_user_name"),
        UniqueConstraint("game_id", "user_email", name="uq_users_game_user_email"),
    )
    user_id = Column(Integer, primary_key=True)
    game_id = Column(Integer, ForeignKey("games.game_id"), nullable=False)
    user_name = Column(String(50), nullable=False)
    user_email = Column(String(255), nullable=False)
    user_level = Column(Integer, nullable=False, default=1)
    user_password = Column(String(255), nullable=True)  # argon2 hash, never plain text
    user_created_at = Column(DateTime, default=datetime.utcnow)
    game = relationship("Game")

    @property
    def game_name(self):
        return self.game.game_name


# Create any tables that are missing in the database
Base.metadata.create_all(engine)

# Seed them with some basic data for testing
SEED_FILE = Path(os.getenv("SEED_FILE", Path(__file__).parent / "seed.json"))
SEED_USERS = os.getenv("SEED_USERS", "false").lower() == "true"


def seed():
    if not SEED_FILE.exists():
        print(f"seed: {SEED_FILE} not found, skipping")
        return
    data = json.loads(SEED_FILE.read_text())

    with SessionLocal() as db:
        # Games are reference data, so they always load.
        for g in data.get("games", []):
            if db.query(Game).filter_by(game_name=g["game_name"]).first() is None:
                db.add(Game(game_name=g["game_name"]))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()  # another pod inserted the same games first, which is fine

        # Test users load only where SEED_USERS=true (staging/local, not prod).
        if not SEED_USERS:
            return

        for u in data.get("users", []):
            game = db.query(Game).filter_by(game_name=u["game"]).first()
            if game is None:
                continue
            exists = db.query(User).filter_by(
                game_id=game.game_id, user_name=u["user_name"]).first()
            if exists is None:
                # "user_password" in seed.json is optional; it is hashed before storing.
                pw = u.get("user_password")
                db.add(User(game_id=game.game_id,
                            user_name=u["user_name"],
                            user_email=u["user_email"],
                            user_level=u.get("user_level", 1),
                            user_password=ph.hash(pw) if pw else None))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()  # same race for users


seed()


# Requests and Responses
class GameOut(BaseModel):
    game_id: int
    game_name: str
    model_config = {"from_attributes": True}


class UserBase(BaseModel):
    user_name: str
    user_email: EmailStr


class UserIn(UserBase):
    # Only used for incoming requests. UserOut does not inherit it,
    # so the password can never appear in a response.
    user_password: str = Field(min_length=8, max_length=128)

    # Login accepts a username OR an email, so a username must never look like
    # an email. Checked on input only (not on UserOut), so old rows can't break responses.
    @field_validator("user_name")
    @classmethod
    def no_at_sign(cls, v: str) -> str:
        if "@" in v:
            raise ValueError("user_name cannot contain '@'")
        return v


class UserOut(UserBase):
    user_id: int
    game_id: int
    game_name: str
    user_level: int
    user_created_at: datetime
    model_config = {"from_attributes": True}


class LoginIn(BaseModel):
    login: str  # a username or an email
    user_password: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


# --- dependencies ---
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_game_id(x_game_id: int = Header(...),
                db: Session = Depends(get_db)) -> int:
    if db.get(Game, x_game_id) is None:
        raise HTTPException(status_code=404, detail="Game not found")
    return x_game_id


bearer = HTTPBearer(auto_error=False)


def create_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.user_id),
        "game_id": user.game_id,
        "iat": now,
        "exp": now + timedelta(minutes=JWT_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def get_current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer),
                     db: Session = Depends(get_db)) -> User:
    unauthorized = HTTPException(status_code=401, detail="Invalid or missing token",
                                 headers={"WWW-Authenticate": "Bearer"})
    if creds is None:
        raise unauthorized
    try:
        payload = jwt.decode(creds.credentials, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise unauthorized
    user = db.get(User, user_id)
    if user is None:
        raise unauthorized
    return user


app = FastAPI(title="users-service")


# returns all games present
@app.get("/games", response_model=list[GameOut])
def list_games(db: Session = Depends(get_db)):
    return db.query(Game).all()


@app.post("/users", response_model=UserOut, status_code=201)
def create_user(body: UserIn,
                game_id: int = Depends(get_game_id),
                db: Session = Depends(get_db)):
    user = User(
        game_id=game_id,
        user_name=body.user_name,
        user_email=body.user_email,
        user_password=ph.hash(body.user_password),
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Name or email already taken in this game")
    db.refresh(user)
    return user


@app.post("/login", response_model=TokenOut)
def login(body: LoginIn,
          game_id: int = Depends(get_game_id),
          db: Session = Depends(get_db)):
    user = db.query(User).filter(
        User.game_id == game_id,
        or_(User.user_name == body.login, User.user_email == body.login),
    ).first()

    # Always run one verify (against a dummy hash if needed) so timing doesn't
    # reveal whether the username exists. Users with no password (e.g. seeded
    # without one) can never log in.
    has_password = user is not None and user.user_password is not None
    stored_hash = user.user_password if has_password else DUMMY_HASH
    try:
        ph.verify(stored_hash, body.user_password)
        ok = has_password
    except (VerificationError, InvalidHashError):
        ok = False

    if not ok:
        # Same message for unknown user and wrong password.
        raise HTTPException(status_code=401, detail="Invalid username or password",
                            headers={"WWW-Authenticate": "Bearer"})
    return TokenOut(access_token=create_token(user))


# Who am I? Requires "Authorization: Bearer <token>"
@app.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)):
    return current_user


# List all users of a given game
@app.get("/users", response_model=list[UserOut])
def list_users(game_id: int = Depends(get_game_id),
               db: Session = Depends(get_db)):
    return db.query(User).filter(User.game_id == game_id).all()


# Get a specific user of the given game
@app.get("/users/{user_id}", response_model=UserOut)
def get_user(user_id: int,
             game_id: int = Depends(get_game_id),
             db: Session = Depends(get_db)):
    user = db.query(User).filter(User.user_id == user_id, User.game_id == game_id).first()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    return user


@app.delete("/users/{user_id}", status_code=204)
def delete_user(user_id: int, game_id: int = Depends(get_game_id),
                db: Session = Depends(get_db)):
    user = db.query(User).filter(User.user_id == user_id, User.game_id == game_id).first()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    db.delete(user)
    db.commit()


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/health/ready")
def ready(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        raise HTTPException(status_code=503, detail="database unavailable")
    return {"status": "ready"}
