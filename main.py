"""Central entry point for the NetShield application."""

from config.settings import HOST, PORT, DEBUG
from src.web.app import create_app


def main():
    """Launch the NetShield development application."""
    app = create_app()
    app.run(host=HOST, port=PORT, debug=DEBUG)


if __name__ == "__main__":
    main()
