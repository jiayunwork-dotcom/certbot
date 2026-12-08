Client
------

.. automodule:: acme.client
   :members:

Restricting requests to the CA's origin
---------------------------------------

When talking to a private CA, :class:`~acme.client.ClientNetwork` can be
told to keep every ACME request on the origin (host and port) of the CA's
directory URL by passing the directory URL as ``allowed_origin``::

   from acme.client import ClientNetwork, ClientV2

   DIRECTORY_URL = 'https://ca.example.com/acme/directory'

   net = ClientNetwork(key, allowed_origin=DIRECTORY_URL)
   directory = ClientV2.get_directory(DIRECTORY_URL, net)
   client = ClientV2(directory, net)

The directory URL must be an absolute HTTPS URL with a host, no user
information or fragment, and, if present, a port in the range 1-65535;
anything else raises :class:`ValueError`. While the restriction is active,
every request target — the directory, nonce fetches, ARI lookups, and
signed POSTs, including each redirect target — must be a valid HTTPS URL on
the same origin (host names compared case-insensitively, port defaulting to
443), or :class:`acme.errors.ClientError` is raised before anything is sent
to it. GET and HEAD requests follow 301, 302, 303, 307, and 308 redirects
preserving the method, while signed POSTs only follow 307 and 308,
re-signing the payload with a fresh nonce for the new URL. At most
``acme.client.MAX_REDIRECT_HOPS`` (3) redirects are followed per call.
