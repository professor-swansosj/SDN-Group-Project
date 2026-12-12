# This script will preform the backup operation on the network device when called on by the app.py.
# The main purpose of this script is to define the NetworkBackup class and provide a function for performing network device backups.
# To do this first import the necessary modules to allow this script to run properly.
# Then we define logging settings to record backup operations and errors.
# After that we confirm the existence of necessary directories for storing backups and logs and have them created if they are not present.
# we will then pull the network device connection parameters from environment variables.
# The NetworkBackup class will use these parameters to establish a connection and perform the backup.
# The class encapsulates two functions: initializing the network device connection parameters and performing the backup operation.
# The device connection parameters are loaded from environment variables using the dotenv library.
# The run backup function will establish a connection to the network device and save its running configuration to a backup file in the backups directory.
# It will also log the success or failure of the backup operation.
# After the class, there is one more function that is directly called on by the app.py to initiate the backup process.
# This function when called on by the app.py will initiate the backup process by creating an instance of the NetworkBackup class and calling its run_backup method.
# The function will handle any exceptions that occur during the backup process and log them accordingly.
# It then returns the result of the backup operation to app.py.
# The last part will print out the result of the backup operation.
# Throughout the script, logging is used to record important events and errors for troubleshooting and auditing purposes.

# Import necessary modules for file handling, logging, environment variable loading, and network device connection.
import os
import logging
from netmiko import NetmikoTimeoutException, NetmikoAuthenticationException, NetmikoBaseException
from datetime import datetime
from pathlib import Path
from netmiko import ConnectHandler


# Define the NetworkBackup class to handle the backup process for network devices.
# This class will manage the connection to the network device, retrieve its running configuration, and save it to a timestamped file.
class NetworkBackup:
    """Connect to a network device and save its configuration."""

    # The __init__ method initializes the device connection parameters using environment variables.
    # It sets default values for device type and port if they are not specified in the environment variables.
    def __init__(self, host, username, password):
        self.device = {
            "device_type": "cisco_ios",
            "host": host,
            "username": username,
            "password": password,
            "port": 22,
            "conn_timeout": 15,
            "auth_timeout": 15
        }

    # The run_backup method performs the actual backup operation.
    # It validates the device credentials, establishes an SSH connection, retrieves the running configuration, and saves it to a file.
    def run_backup(self):
        """Retrieve and save the running configuration."""

        # Using error handling to catch and log any issues during the backup process.
        try:

            # Validate required device credentials before attempting connection.
            # Check if the essential device credentials are provided and not left as placeholders.
            for key in ["host", "username", "password"]:
                value = self.device.get(key)
                if not value or value.startswith("your_"):
                    raise ValueError("Device credentials are not configured.")

            # Logging that the backup process has started
            logging.info("START_BACKUP_STARTED")
            print("Starting backup process...")


            # Attempt to establish an SSH connection to the device.
            with ConnectHandler(**self.device) as connection:

                # Check if the SSH connection is alive.
                if not connection.is_alive():
                    # Log and print an error message if the SSH connection is not alive.
                    logging.error("SSH_CONNECTION_FAILED")
                    print("SSH connection could not be established.")
                    raise ConnectionError("SSH connection could not be established.")
                else:
                    # Log and print a message indicating successful SSH connection.
                    logging.info("SSH_CONNECTION_SUCCESSFUL")
                    print("SSH connection established successfully.")


                # Retrieve the running configuration from the device.
                logging.info("RETRIEVING_RUNNING_CONFIGURATION")
                print("Retrieving running configuration...")
                configuration = connection.send_command(
                    "show running-config",
                    read_timeout=30
                )

                # Validate that the retrieved running configuration is not empty and does not contain errors.
                if not configuration.strip():
                    logging.error("RUNNING_CONFIGURATION_EMPTY")
                    print("Running configuration is empty.")
                    raise ValueError("Running configuration is empty.")
                elif "% Invalid input" in configuration or "% Authorization failed" in configuration:
                    logging.error("CONFIGURATION_COMMAND_FAILED")
                    print("Configuration command failed.")
                    raise ValueError("Configuration command failed.")
                else:
                    logging.info("RUNNING_CONFIGURATION_RETRIEVED")
                    print("Running configuration retrieved.")


            # Generate a timestamped filepath for the backup file
            filepath = f"backups/devnet_running_config_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}.txt"


            # Save the configuration
            Path(filepath).write_text(configuration, encoding="utf-8")

            # Inform the user that the backup has been saved successfully.
            print(f"Backup saved to {filepath}")
            logging.info("BACKUP_SUCCESS: %s", filepath)

            # Return a message indicating the backup was completed successfully.
            return f"Backup completed successfully: {filepath}"

        # Handle any exceptions that occur during the backup process. like bad password or connection issues
        # The logging will also send a traceback of the error to the file so it can be reviewed later for debugging purposes.
        except NetmikoTimeoutException as timeout_error:
            print(f"Backup failed: {type(timeout_error).__name__}: {timeout_error}")
            raise
        except NetmikoAuthenticationException as auth_error:
            print(f"Backup failed: {type(auth_error).__name__}: {auth_error}")
            raise
        except NetmikoBaseException as netmiko_error:
            print(f"Backup failed: {type(netmiko_error).__name__}: {netmiko_error}")
            raise
        except ConnectionError as conn_error:
            print(f"Backup failed: {type(conn_error).__name__}: {conn_error}")
            raise

# the callable function for Flask to trigger the network backup
def backup_configuration(host, username, password):
    """Allow Flask to call the network backup."""

    backup = NetworkBackup(host, username, password)
    return backup.run_backup()

# allow the script to be run independently for testing purposes
# This is going to be covered up by comments so if someone wants to run this script independently for testing, they can do so.
#if __name__ == "__main__":
#    try:
#        print(backup_configuration("host", "username", "password"))
#    except Exception as error:
#        print(f"Backup failed: {type(error).__name__}: {error}")
#        raise SystemExit(1)

    