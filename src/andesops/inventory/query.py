"""The question for Azure Resource Graph. AndesOps writes it and never sends it."""

import json

PAGE = 1000
# Only identifiers leave Azure, never the settings of a resource. Azure does not guarantee the
# case of an identifier. The network interface of a private endpoint counts as the endpoint.
QUERY = """Resources
| where type =~ 'microsoft.network/virtualnetworks'
    or tostring(properties) contains '/virtualNetworks/'
| project id, type,
    links = extract_all(@'(?i)"(/subscriptions/[^"]+/virtualNetworks/[^"]+)"',
        tostring(properties)),
    part_of = tostring(properties.privateEndpoint.id)
| order by id asc"""


def request(skip: int = 0) -> str:
    """The body of the request for one page."""
    return json.dumps({
        "query": QUERY,
        "options": {"resultFormat": "objectArray", "$top": PAGE, "$skip": skip},
    }, indent=2)
