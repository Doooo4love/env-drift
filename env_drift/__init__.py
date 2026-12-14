"""Find where your .env, .env.example, and your code disagree."""

from .cli import looks_like_real_secret, parse_env_text, scan

__version__ = "0.1.0"
__all__ = ["scan", "parse_env_text", "looks_like_real_secret",
           "__version__"]
