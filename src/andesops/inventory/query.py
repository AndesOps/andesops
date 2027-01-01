"""The question for Azure Resource Graph, which only reads."""

import json

PAGE = 1000
URL = ("https://management.azure.com/providers/Microsoft.ResourceGraph/resources"
       "?api-version=2022-10-01")
# Only what connects one resource with another leaves Azure: identifiers, names of services and
# identities. No other setting does. The network interface of a private endpoint counts as the
# endpoint. Azure keeps the roles in another table.
QUERY = """Resources
| extend content = strcat(tostring(properties), tostring(identity))
| project id, type,
    links = extract_all(@'(?i)"(/subscriptions/[^"]+)"', content),
    hosts = extract_all(@'(?i)([a-z0-9-]+\\.(?:[a-z0-9-]+\\.)*(?:windows\\.net|azure\\.net|azure\\.com|azurecr\\.io|azurewebsites\\.net|azconfig\\.io|azurecontainerapps\\.io|azurefd\\.net|azureedge\\.net|trafficmanager\\.net))', content),
    principals = extract_all(@'(?i)"principalId":"([0-9a-f-]+)"', strcat(tostring(identity),
        iff(type =~ 'microsoft.managedidentity/userassignedidentities', tostring(properties), ''))),
    scope = '',
    part_of = tostring(properties.privateEndpoint.id)
| union (AuthorizationResources
    | where type =~ 'microsoft.authorization/roleassignments'
    | project id, type, links = dynamic(null), hosts = dynamic(null),
        principals = extract_all(@'([0-9a-f-]+)', tostring(properties.principalId)),
        scope = tostring(properties.scope),
        part_of = '')
| order by id asc"""  # noqa: E501


def request(skip: int = 0) -> str:
    """The body of the request for one page."""
    return json.dumps({
        "query": QUERY,
        "options": {"resultFormat": "objectArray", "$top": PAGE, "$skip": skip},
    }, indent=2)
