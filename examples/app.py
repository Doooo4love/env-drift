import os

DATABASE_URL = os.environ["DATABASE_URL"]
API_KEY = os.environ["API_KEY"]
REDIS_URL = os.getenv("REDIS_URL")
DEBUG = os.environ.get("DEBUG", "false") == "true"

# Added for the payments launch. Nobody updated .env.example.
STRIPE_WEBHOOK_SECRET = os.environ["STRIPE_WEBHOOK_SECRET"]

# Set by the platform, not by us, so env-drift leaves it alone.
HOME_DIR = os.environ.get("HOME")

# Read by an old migration script that no longer ships.
LEGACY_FLAG = os.environ.get("LEGACY_FLAG")  # env-drift: ignore
