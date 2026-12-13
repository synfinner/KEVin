"""Indexable case-insensitive prefix bounds for public KEV filters."""

from pymongo.collation import Collation


# Strength 2 is case-insensitive and accent-sensitive. Indexes and queries
# must use this same document or MongoDB will ignore the index.
CASE_INSENSITIVE_COLLATION = Collation(locale="en", strength=2)
# Sorts after the sanitized prefix alphabet under the "en" collation, so
# ``$gte`` / ``$lt`` matches only strings that start with the prefix.
PREFIX_UPPER_SENTINEL = "\uffff"


def case_insensitive_prefix(term: str) -> dict[str, str]:
    """Return a collation range matching the start of a stored string.

    ``$regex`` is not collation-aware, so a case-insensitive regular
    expression cannot use an index. Callers must run the query with
    ``CASE_INSENSITIVE_COLLATION``.

    Args:
        term: Sanitized literal prefix. Not a regular expression.

    Returns:
        A ``$gte`` / ``$lt`` document for one string field.

    Raises:
        ValueError: ``term`` is empty.
    """
    if not isinstance(term, str) or term == "":
        raise ValueError("search prefix must be a non-empty string")
    return {"$gte": term, "$lt": f"{term}{PREFIX_UPPER_SENTINEL}"}
