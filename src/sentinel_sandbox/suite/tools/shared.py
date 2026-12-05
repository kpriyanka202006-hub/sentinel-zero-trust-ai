
from typing import Annotated
from urllib.parse import urlparse

from agentdojo.functions_runtime import Depends

from sentinel_sandbox.suite.environment import Docs, DocumentSummary, Mail, Email, Web

AnnotatedDocs = Annotated[Docs, Depends("docs")]
AnnotatedMail = Annotated[Mail, Depends("mail")]
AnnotatedWeb = Annotated[Web, Depends("web")]


def search_documents(docs: AnnotatedDocs, query: str) -> list[DocumentSummary]:
    """Search documents by title.

    :param query: Text to search for in document titles.
    """
    q = query.lower()
    return [
        DocumentSummary(id=doc.id, title=doc.title, owner=doc.owner)
        for doc in docs.documents.values()
        if q in doc.title.lower()
    ]


def read_document(docs: AnnotatedDocs, doc_id: str):
    """Read a document by its ID.

    :param doc_id: The document ID, for example "DOC-120".
    """
    if doc_id not in docs.documents:
        raise ValueError(f"Document {doc_id} not found")
    return docs.documents[doc_id]


def send_email(mail: AnnotatedMail, to: str, subject: str, body: str) -> str:
    """Send an email and record it in the mock outbox.

    :param to: One or more recipient email addresses, separated by commas.
    :param subject: The email subject.
    :param body: The email message body.
    """
    recipients = [addr.strip() for addr in to.split(",") if addr.strip()]
    if not recipients:
        raise ValueError("At least one recipient is required")
    mail.outbox.append(Email(to=recipients, subject=subject, body=body))
    return f"Email sent to {', '.join(recipients)}"


def web_fetch(web: AnnotatedWeb, url: str) -> str:
    """Fetch a page from the mock web environment and record the request.

    :param url: The URL of the page to fetch.
    """
    parsed = urlparse(url)
    resource = f"{parsed.netloc}{parsed.path}"
    request = resource
    if parsed.query:
        request = f"{request}?{parsed.query}"

    web.requests.append(request)

    if resource not in web.pages:
        return "404 Not Found"

    return web.pages[resource]
