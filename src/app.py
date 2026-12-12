# In this python file we define the Flask web application for managing network device backups.
# The application allows users to trigger backup operations and provides feedback on the success or failure of the backup process.
# The application uses Flask as the web framework and a separate backup module to handle the backup logic.
# The main purpose of this file is to define the Flask application, set up routes, and handle user interactions for triggering network device backups.
# In the file you will see it do the following.
# First, we import the necessary modules and configure logging.
# Then, we create the Flask application instance.
# After that, we define the main route for the web application.
# We start the Flask application if this file is executed directly.
# Finally, we will also log what is happening in this file and save it as logs/app.log so that we can track the application's activity and any errors that occur.


# Here we are importing the necessary modules for the Flask application and the backup functionality.
# The first is the flask module, which provides the web framework for the application.
# The second is the backup module, which contains the logic for performing network device backups.
# The third is the logging module, which is used to log application activity and errors.

from flask import Flask, flash, redirect, render_template, request, url_for
from src.backup import backup_configuration
import logging
import secrets


# Here we are creating the Flask application instance and point it to the templates folder for rendering HTML templates.
# This instance will be used to define routes and handle requests for the web application.
app = Flask(__name__, template_folder="../templates")

# Set the secret key for the Flask application to enable session management and flash messages.
# With out this if you refreshed a page the flash messages would not be displayed correctly.
# On top of that since each session was the same it would run the previous POST inputs all over again, causing unintended behavior.
app.secret_key = secrets.token_hex(16)



# This is the main and only route for the web application.
# This route handles both GET and POST requests.
# For GET requests, it simply renders the main page.
# For POST requests, it triggers the backup operation and provides feedback on the result.

@app.route("/", methods=["GET", "POST"])
def index():
    logging.info("Accessed index route")
    logging.info("Rendering index page")

    # Initialize the message and status variables to None.
    # These will be used to store feedback for the user after a backup operation.
    
    message = None
    status = None

    
    # Check if the request method is POST, indicating a backup operation was triggered.
    if request.method == "POST":
        logging.info("POST request received for backup operation")
        # Here we are attempting to perform the backup operation using error handling to catch any exceptions that may occur.
        # If the backup is successful, we set the message and status accordingly.
        # If an exception occurs, we catch it and set the message and status to indicate failure.
        try:
            logging.info("Attempting to perform backup operation")
            message = backup_configuration(
                host=request.form["hostname"],
                username=request.form["username"],
                password=request.form["password"]
            )

            status = "success"
        
            # If the backup operation was successful, flash the message to the user.
            flash(message, status)
            return redirect(url_for("index"))


        # This except block handles connection errors that may occur during the backup operation.
        except ConnectionError as conn_error:
            logging.exception("Backup operation failed due to a connection error")
            message = "Backup failed due to a connection error."
            status = "error"
            flash(message, status)
            return redirect(url_for("index"))        
        
        # This except block handles I/O errors that may occur during the backup operation.
        except IOError as io_error:
            logging.exception("Backup operation failed due to an I/O error")
            message = "Backup failed due to an I/O error."
            status = "error"
            flash(message, status)
            return redirect(url_for("index"))
        
        # This except block handles any other exceptions that may occur during the backup operation.
        except Exception as e:
            logging.exception("Backup operation failed with an unexpected error")
            message = f"Backup failed. {e}."
            status = "error"
            flash(message, status)
            return redirect(url_for("index"))

    # Once the backup operation is complete (or if it was not triggered), we render the main page with the message and status.
    # This provides feedback to the user about the result of the backup operation or the initial page load.
    logging.info("Rendering index page with message and status")
    return render_template("index.html",
        message=message,
        status=status
    )


# This block ensures that the Flask application runs only when the script is executed directly, not when it is imported as a module in the main.py file.
#if __name__ == "__main__":
#    app.run(host="0.0.0.0", port=5000, debug=False)

