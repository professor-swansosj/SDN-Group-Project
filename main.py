# Entry point for running the Flask group project.
# This script serves as the entry point for the Flask application and starts the server when executed.
# It imports the Flask app from the src.app module and runs it on host 0.0.0.0 and port 5000.
# The debug mode is set to False for production use.
# To make sure it is working properly we will import the necessary modules and the Flask app before running the server.

# Import and configuring logging for the Flask application.
# This section sets up logging for the application, capturing INFO level and above messages.
import logging
import datetime
from pathlib import Path

# This section defines the base directory, backup directory, and log directory for storing backup files and logs.
# If these directories do not exist inside the base directory, they will be created.
# However, if they already exist, then instead we will have it output a line statingthat the directories already exist.
BASE_DIR = Path(__file__).resolve().parent
BACKUP_DIR = BASE_DIR / "backups"
LOG_DIR = BASE_DIR / "logs"


# This section checks for the existence of the backup and log directories and creates them if they do not exist.
# We are using if statements to check if the directories exist and then run the creation commands only if they are not already created.
if not BACKUP_DIR.exists():
    print(f"Backup directory does not exist, creating it...")
    BACKUP_DIR.mkdir()
    print(f"Created backup directory: {BACKUP_DIR}")
else:
    print(f"Backup directory already exists: {BACKUP_DIR}")

if not LOG_DIR.exists():
    print(f"Log directory does not exist, creating it...")
    LOG_DIR.mkdir()
    print(f"Created log directory: {LOG_DIR}")
else:
    print(f"Log directory already exists: {LOG_DIR}")


# Configure basic logging settings for all python scripts in the application.
# This ensures that all log messages from all python scripts with level INFO and above are captured and sent to logs/main.log
logging.basicConfig(level=logging.INFO, filename="logs/application_logs.log", format="%(asctime)s - %(levelname)s - %(message)s")

# Log the setup of the log and backup directories.
logging.info("log directory and backup directory are set up: %s, %s", LOG_DIR, BACKUP_DIR)



# Import the Flask app from the src.app module.
from src.app import app

# Define the main function to start the Flask application.
def main():

    # Logging start of flask
    logging.info("Starting Flask application at %s", datetime.datetime.now())
    app.run(host="0.0.0.0", port=5000, debug=False)


# Entry point check to ensure the main function is called when the script is executed directly.
if __name__ == "__main__":
    main()