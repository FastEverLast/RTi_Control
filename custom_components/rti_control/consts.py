# Just a constant file where important constants related to the code are store, nothing more, nothing less.

DOMAIN = "rti_control"
PORT = 4110

CONNECT_TIMEOUT = 5
READ_TIMEOUT = 7
END_TIMEOUT = 90  # Different than the other two timeouts; technically not even a timeout because the connection will always be closed after this duration
