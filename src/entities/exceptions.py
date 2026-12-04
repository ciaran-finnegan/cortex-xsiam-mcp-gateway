class PAPIClientError(Exception):
    """Base exception for PAPI client errors"""

    def __init__(self, *args, status_code: int | None = None):
        super().__init__(*args)
        # The upstream HTTP status, when the error came from a response. Metadata only.
        self.status_code = status_code


class PAPIConnectionError(PAPIClientError):
    """Raised when there's a connection issue with the PAPI server"""
    pass


class PAPIAuthenticationError(PAPIClientError):
    """Raised when there's an authentication issue with the PAPI server"""
    pass


class PAPIServerError(PAPIClientError):
    """Raised when the PAPI server returns a server error (5xx)"""
    pass


class PAPIClientRequestError(PAPIClientError):
    """Raised when there's a client request error (4xx)"""
    pass


class PAPIResponseError(PAPIClientError):
    """Raised when the response from PAPI server is invalid or empty"""
    pass
