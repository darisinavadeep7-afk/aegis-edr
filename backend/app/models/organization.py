"""Organization (tenant) model."""

from sqlalchemy import Boolean, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Organization(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), nullable=False, unique=True, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    max_endpoints: Mapped[int] = mapped_column(Integer, default=1000, nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, default=90, nullable=False)
    response_policy_mode: Mapped[str] = mapped_column(
        String(32), default="monitor_only", nullable=False
    )
