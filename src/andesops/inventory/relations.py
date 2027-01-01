"""What the types of Azure mean when one of them mentions another.

Azure writes some relations in both directions: a virtual machine mentions its network interface,
and the network interface mentions its virtual machine. Only the first one needs the other.
"""

NAMES = """
microsoft.apimanagement/service API Management service
microsoft.app/containerapps container app
microsoft.app/managedenvironments container environment
microsoft.appconfiguration/configurationstores configuration store
microsoft.authorization/roleassignments role
microsoft.automation/automationaccounts automation account
microsoft.batch/batchaccounts batch account
microsoft.cache/redis Redis cache
microsoft.cdn/profiles Front Door or CDN profile
microsoft.cognitiveservices/accounts AI service
microsoft.compute/availabilitysets availability set
microsoft.compute/diskencryptionsets disk encryption set
microsoft.compute/disks disk
microsoft.compute/galleries image gallery
microsoft.compute/galleries/images image definition
microsoft.compute/images image
microsoft.compute/snapshots snapshot
microsoft.compute/virtualmachines virtual machine
microsoft.compute/virtualmachinescalesets virtual machine scale set
microsoft.containerinstance/containergroups container group
microsoft.containerregistry/registries container registry
microsoft.containerservice/managedclusters Kubernetes cluster
microsoft.databricks/workspaces Databricks workspace
microsoft.datafactory/factories data factory
microsoft.dbformysql/flexibleservers MySQL server
microsoft.dbforpostgresql/flexibleservers PostgreSQL server
microsoft.documentdb/databaseaccounts Cosmos DB account
microsoft.eventgrid/systemtopics event topic
microsoft.eventhub/namespaces event hub namespace
microsoft.insights/actiongroups action group
microsoft.insights/activitylogalerts activity alert
microsoft.insights/components Application Insights component
microsoft.insights/datacollectionrules data collection rule
microsoft.insights/metricalerts metric alert
microsoft.insights/scheduledqueryrules log alert
microsoft.keyvault/vaults key vault
microsoft.logic/workflows logic app
microsoft.machinelearningservices/workspaces machine learning workspace
microsoft.managedidentity/userassignedidentities managed identity
microsoft.network/applicationgateways application gateway
microsoft.network/applicationsecuritygroups application security group
microsoft.network/azurefirewalls firewall
microsoft.network/bastionhosts bastion
microsoft.network/connections gateway connection
microsoft.network/dnszones DNS zone
microsoft.network/firewallpolicies firewall policy
microsoft.network/loadbalancers load balancer
microsoft.network/natgateways NAT gateway
microsoft.network/networkinterfaces network interface
microsoft.network/networksecuritygroups network security group
microsoft.network/privatednszones private DNS zone
microsoft.network/privatednszones/virtualnetworklinks private DNS link
microsoft.network/privateendpoints private endpoint
microsoft.network/privatelinkservices private link service
microsoft.network/publicipaddresses public IP address
microsoft.network/routetables route table
microsoft.network/virtualnetworkgateways network gateway
microsoft.network/virtualnetworks virtual network
microsoft.operationalinsights/workspaces log workspace
microsoft.recoveryservices/vaults recovery vault
microsoft.search/searchservices search service
microsoft.servicebus/namespaces service bus namespace
microsoft.sql/managedinstances SQL managed instance
microsoft.sql/servers SQL server
microsoft.sql/servers/databases SQL database
microsoft.sql/servers/elasticpools SQL elastic pool
microsoft.sqlvirtualmachine/sqlvirtualmachines SQL Server virtual machine
microsoft.storage/storageaccounts storage account
microsoft.synapse/workspaces Synapse workspace
microsoft.web/certificates web certificate
microsoft.web/serverfarms App Service plan
microsoft.web/sites web app
microsoft.web/sites/slots web app slot
microsoft.web/staticsites static web app
"""
LABELS = dict(line.split(" ", 1) for line in NAMES.split("\n") if line)
NETWORK = "microsoft.network/virtualnetworks"

# One type and what it only records; * is everything and - an exception. The other side needs it,
# or it is a copy that works alone.
_RECORDS = """
microsoft.compute/availabilitysets microsoft.compute/virtualmachines
microsoft.compute/capacityreservationgroups *
microsoft.compute/disks *  -microsoft.compute/diskencryptionsets -microsoft.compute/diskaccesses
microsoft.compute/galleries * -microsoft.compute/diskencryptionsets
microsoft.compute/hostgroups *
microsoft.compute/images * -microsoft.compute/diskencryptionsets
microsoft.compute/proximityplacementgroups *
microsoft.compute/snapshots * -microsoft.compute/diskencryptionsets -microsoft.compute/diskaccesses
microsoft.compute/virtualmachines microsoft.compute/images microsoft.compute/galleries
microsoft.network/applicationgateways microsoft.network/networkinterfaces microsoft.compute/virtualmachinescalesets
microsoft.network/ddosprotectionplans *
microsoft.network/firewallpolicies microsoft.network/azurefirewalls
microsoft.network/frontdoorwebapplicationfirewallpolicies *
microsoft.network/applicationgatewaywebapplicationfirewallpolicies *
microsoft.network/ipgroups *
microsoft.network/loadbalancers microsoft.network/networkinterfaces microsoft.compute/virtualmachinescalesets
microsoft.network/natgateways microsoft.network/virtualnetworks
microsoft.network/networkintentpolicies *
microsoft.network/networkinterfaces microsoft.compute/virtualmachines microsoft.compute/virtualmachinescalesets microsoft.network/privatelinkservices
microsoft.network/networksecuritygroups * -microsoft.network/applicationsecuritygroups
microsoft.network/privatelinkservices microsoft.network/networkinterfaces
microsoft.network/publicipaddresses * -microsoft.network/publicipprefixes -microsoft.network/ddosprotectionplans
microsoft.network/publicipprefixes *
microsoft.network/routetables *
microsoft.network/serviceendpointpolicies microsoft.network/virtualnetworks
microsoft.network/virtualnetworks * -microsoft.network/virtualnetworks -microsoft.network/networksecuritygroups -microsoft.network/routetables -microsoft.network/natgateways -microsoft.network/ddosprotectionplans -microsoft.network/serviceendpointpolicies
"""  # noqa: E501
RECORDS = {line.split()[0]: frozenset(line.split()[1:]) for line in _RECORDS.split("\n") if line}
# The service at the other end records its private endpoint, whatever its type is.
ALWAYS_RECORDED = frozenset({"microsoft.network/privateendpoints",
                             "microsoft.insights/privatelinkscopes"})

# These watch a resource and lose nothing without it, except what they send to.
WATCHERS = ("microsoft.alertsmanagement/", "microsoft.insights/", "microsoft.security/",
            "microsoft.portal/", "microsoft.operationsmanagement/",
            "microsoft.network/networkwatchers")
RECEIVERS = frozenset({
    "microsoft.eventhub/namespaces", "microsoft.insights/actiongroups",
    "microsoft.insights/components", "microsoft.insights/datacollectionendpoints",
    "microsoft.keyvault/vaults", "microsoft.managedidentity/userassignedidentities",
    "microsoft.operationalinsights/workspaces", "microsoft.storage/storageaccounts",
})
# Azure creates these with the resource that contains them.
AUTOMATIC = frozenset({"microsoft.compute/virtualmachines/extensions",
                       "microsoft.compute/virtualmachinescalesets/extensions"})


def main_kind(kind: str) -> str:
    """The type without the parts inside it: a subnet counts as its network."""
    return "/".join(kind.split("/")[:2])


def needs(user: str, used: str) -> bool:
    """Whether a type needs another that it mentions, instead of only recording or watching it."""
    user, used = main_kind(user), main_kind(used)
    if used in ALWAYS_RECORDED:
        return False
    if user.startswith(WATCHERS) and used not in RECEIVERS:
        return False
    recorded = RECORDS.get(user, frozenset())
    return not (used in recorded or ("*" in recorded and f"-{used}" not in recorded))


def label(kind: str) -> str:
    """A name for people, or the type itself: a part must not look like what contains it."""
    return LABELS.get(kind) or f"{kind} resource"
