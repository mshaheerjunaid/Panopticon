"""Runtime settings, read from PANOPTICON_ environment variables or a .env file."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

from panopticon.net import IPNetwork, parse_networks


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PANOPTICON_", env_file=".env", extra="ignore"
    )

    environment: str = "development"

    # Comma-separated CIDRs of proxies allowed to set X-Forwarded-For.
    # Empty means trust nothing and always use the socket peer.
    trusted_proxies: str = ""

    # How long enriched connection records are kept before purge (see THREAT_MODEL).
    retention_days: int = 30

    # Paths to MaxMind databases. Empty means that field is not enriched.
    # City and ASN come from the free GeoLite2 tier; connection type and the
    # anonymity flags need a paid database.
    # Synthesise plausible locations when no database is present, so the map
    # can be demonstrated. Clearly labelled as synthetic wherever it is shown.
    demo_geo: bool = False

    geo_city_db: str = ""
    geo_asn_db: str = ""
    geo_connection_type_db: str = ""
    geo_anonymous_db: str = ""

    # Store a keyed hash of each address instead of the address itself.
    # Clustering still works, since it never uses the address as a feature.
    pseudonymize_ips: bool = False
    pseudonym_salt: str = ""

    # Bearer token for the dashboard. Empty means the dashboard stays closed.
    dashboard_token: str = ""

    # Redis connection for shared storage. Empty uses an in-process window, which
    # is fine for one worker and for the demonstration, but each worker would
    # otherwise keep its own partial view and see only a fraction of the traffic.
    redis_url: str = ""
    event_capacity: int = 10000

    # Upper bound on sources fed to the clusterer in one pass. Clustering cost
    # grows with the square of the source count, so this is a load guard.
    max_sources_per_analysis: int = 5000

    def check(self) -> None:
        """Refuse unsafe production combinations. Called at startup."""
        if self.environment != "production":
            return
        if self.pseudonymize_ips and not self.pseudonym_salt:
            raise ValueError("pseudonymize_ips is on but pseudonym_salt is empty")
        if self.trusted_proxies and not self.dashboard_token:
            raise ValueError("dashboard_token must be set in production")

    @property
    def trusted_networks(self) -> tuple[IPNetwork, ...]:
        return parse_networks(self.trusted_proxies)

    @property
    def geo_paths(self) -> dict[str, str]:
        return {
            "city": self.geo_city_db,
            "asn": self.geo_asn_db,
            "connection_type": self.geo_connection_type_db,
            "anonymous": self.geo_anonymous_db,
        }


@lru_cache
def get_settings() -> Settings:
    return Settings()
