"""Vercel entry point for the RGS HTTP handler."""

from server import RGSHandler, initialize_database


initialize_database()


class handler(RGSHandler):
    """Expose the existing handler through Vercel's Python runtime."""

    pass
