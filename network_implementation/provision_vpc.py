"""Optional VPC provisioning (W3 Lab 2/3/4 patterns) — called from provision_network.py --with-vpc."""

import time

from botocore.exceptions import ClientError

from config import PRIVATE_SUBNET_CIDR, PUBLIC_SUBNET_CIDR, VPC_CIDR


def _tag(ec2, resource_id: str, key: str, value: str, resource_type: str):
  ec2.create_tags(
    Resources=[resource_id],
    Tags=[{"Key": key, "Value": value}],
  )


def provision_vpc(ec2, names: dict, region: str) -> dict:
  """Create VPC, subnets, IGW, NAT, route tables, SGs, NACL, and endpoints."""
  vpc_id = _get_or_create_vpc(ec2, names["vpc_name"])
  _enable_dns_hostnames(ec2, vpc_id)

  azs = ec2.describe_availability_zones(
    Filters=[{"Name": "region-name", "Values": [region]}]
  )["AvailabilityZones"]
  az = azs[0]["ZoneName"]

  public_subnet_id = _get_or_create_subnet(
    ec2, vpc_id, PUBLIC_SUBNET_CIDR, az, names["public_subnet"]
  )
  private_subnet_id = _get_or_create_subnet(
    ec2, vpc_id, PRIVATE_SUBNET_CIDR, az, names["private_subnet"]
  )

  ec2.modify_subnet_attribute(
    SubnetId=public_subnet_id, MapPublicIpOnLaunch={"Value": True}
  )

  igw_id = _get_or_create_igw(ec2, vpc_id, f"{names['vpc_name']}-igw")
  nat_id = _get_or_create_nat(ec2, public_subnet_id, f"{names['vpc_name']}-nat")

  public_rt = _ensure_public_routes(ec2, vpc_id, public_subnet_id, igw_id)
  private_rt = _ensure_private_routes(ec2, vpc_id, private_subnet_id, nat_id)

  lambda_sg = _get_or_create_sg(
    ec2,
    vpc_id,
    names["sg_lambda"],
    "Lambda functions — no inbound",
    [],
    [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
  )
  endpoint_sg = _get_or_create_sg(
    ec2,
    vpc_id,
    names["sg_endpoints"],
    "VPC interface endpoints",
    [
      {
        "IpProtocol": "tcp",
        "FromPort": 443,
        "ToPort": 443,
        "UserIdGroupPairs": [{"GroupId": lambda_sg}],
      }
    ],
    [{"IpProtocol": "-1", "FromPort": 0, "ToPort": 0, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
  )

  _configure_private_nacl(ec2, vpc_id, private_subnet_id)

  ddb_endpoint = _ensure_dynamodb_endpoint(ec2, vpc_id, private_rt)
  s3_endpoint = _ensure_s3_endpoint(ec2, vpc_id, private_rt)
  kms_endpoint = _ensure_kms_endpoint(
    ec2, vpc_id, private_subnet_id, endpoint_sg, region
  )

  return {
    "vpc_id": vpc_id,
    "public_subnet_id": public_subnet_id,
    "private_subnet_id": private_subnet_id,
    "lambda_security_group_id": lambda_sg,
    "endpoint_security_group_id": endpoint_sg,
    "dynamodb_endpoint_id": ddb_endpoint,
    "s3_endpoint_id": s3_endpoint,
    "kms_endpoint_id": kms_endpoint,
  }


def _get_or_create_vpc(ec2, name: str) -> str:
  vpcs = ec2.describe_vpcs(Filters=[{"Name": "tag:Name", "Values": [name]}])["Vpcs"]
  if vpcs:
    print(f"[exists]  VPC {name} ({vpcs[0]['VpcId']})")
    return vpcs[0]["VpcId"]
  resp = ec2.create_vpc(CidrBlock=VPC_CIDR)
  vpc_id = resp["Vpc"]["VpcId"]
  _tag(ec2, vpc_id, "Name", name, "vpc")
  print(f"[created] VPC {name} ({vpc_id})")
  return vpc_id


def _enable_dns_hostnames(ec2, vpc_id: str):
  ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
  ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})


def _get_or_create_subnet(ec2, vpc_id: str, cidr: str, az: str, name: str) -> str:
  subs = ec2.describe_subnets(
    Filters=[
      {"Name": "vpc-id", "Values": [vpc_id]},
      {"Name": "tag:Name", "Values": [name]},
    ]
  )["Subnets"]
  if subs:
    print(f"[exists]  Subnet {name} ({subs[0]['SubnetId']})")
    return subs[0]["SubnetId"]
  resp = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=az)
  subnet_id = resp["Subnet"]["SubnetId"]
  _tag(ec2, subnet_id, "Name", name, "subnet")
  print(f"[created] Subnet {name} ({subnet_id})")
  return subnet_id


def _get_or_create_igw(ec2, vpc_id: str, name: str) -> str:
  igws = ec2.describe_internet_gateways(
    Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}]
  )["InternetGateways"]
  if igws:
    return igws[0]["InternetGatewayId"]
  resp = ec2.create_internet_gateway()
  igw_id = resp["InternetGateway"]["InternetGatewayId"]
  _tag(ec2, igw_id, "Name", name, "internet-gateway")
  ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
  print(f"[created] Internet Gateway {igw_id}")
  return igw_id


def _get_or_create_nat(ec2, public_subnet_id: str, name: str) -> str:
  nats = ec2.describe_nat_gateways(
    Filter=[{"Name": "subnet-id", "Values": [public_subnet_id]}]
  )["NatGateways"]
  for nat in nats:
    if nat.get("State") in ("available", "pending"):
      return nat["NatGatewayId"]
  resp = ec2.allocate_address(Domain="vpc")
  alloc_id = resp["AllocationId"]
  resp = ec2.create_nat_gateway(SubnetId=public_subnet_id, AllocationId=alloc_id)
  nat_id = resp["NatGateway"]["NatGatewayId"]
  _tag(ec2, nat_id, "Name", name, "nat-gateway")
  print(f"[created] NAT Gateway {nat_id} (waiting...)")
  waiter = ec2.get_waiter("nat_gateway_available")
  waiter.wait(NatGatewayIds=[nat_id])
  return nat_id


def _ensure_public_routes(ec2, vpc_id: str, subnet_id: str, igw_id: str) -> str:
  rts = ec2.describe_route_tables(
    Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}]
  )["RouteTables"]
  if not rts:
    resp = ec2.create_route_table(VpcId=vpc_id)
    rt_id = resp["RouteTable"]["RouteTableId"]
    ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet_id)
  else:
    rt_id = rts[0]["RouteTableId"]
  try:
    ec2.create_route(
      RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id
    )
  except ClientError as e:
    if "RouteAlreadyExists" not in str(e):
      raise
  return rt_id


def _ensure_private_routes(ec2, vpc_id: str, subnet_id: str, nat_id: str) -> str:
  rts = ec2.describe_route_tables(
    Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}]
  )["RouteTables"]
  if not rts:
    resp = ec2.create_route_table(VpcId=vpc_id)
    rt_id = resp["RouteTable"]["RouteTableId"]
    ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet_id)
  else:
    rt_id = rts[0]["RouteTableId"]
  try:
    ec2.create_route(
      RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", NatGatewayId=nat_id
    )
  except ClientError as e:
    if "RouteAlreadyExists" not in str(e):
      raise
  return rt_id


def _get_or_create_sg(ec2, vpc_id: str, name: str, desc: str, inbound, outbound) -> str:
  sgs = ec2.describe_security_groups(
    Filters=[
      {"Name": "vpc-id", "Values": [vpc_id]},
      {"Name": "group-name", "Values": [name]},
    ]
  )["SecurityGroups"]
  if sgs:
    print(f"[exists]  Security group {name} ({sgs[0]['GroupId']})")
    return sgs[0]["GroupId"]
  resp = ec2.create_security_group(
    GroupName=name, Description=desc, VpcId=vpc_id
  )
  sg_id = resp["GroupId"]
  if inbound or outbound:
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=inbound)
    ec2.authorize_security_group_egress(GroupId=sg_id, IpPermissions=outbound)
  print(f"[created] Security group {name} ({sg_id})")
  return sg_id


def _configure_private_nacl(ec2, vpc_id: str, subnet_id: str):
  subnets = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"]
  nacl_id = subnets[0].get("NetworkAclId")
  if not nacl_id:
    return
  try:
    ec2.create_network_acl_entry(
      NetworkAclId=nacl_id,
      RuleNumber=100,
      Protocol="-1",
      RuleAction="allow",
      Egress=False,
      CidrBlock="10.10.0.0/16",
    )
    ec2.create_network_acl_entry(
      NetworkAclId=nacl_id,
      RuleNumber=110,
      Protocol="6",
      RuleAction="allow",
      Egress=False,
      CidrBlock="0.0.0.0/0",
      PortRange={"From": 1024, "To": 65535},
    )
    ec2.create_network_acl_entry(
      NetworkAclId=nacl_id,
      RuleNumber=100,
      Protocol="6",
      RuleAction="allow",
      Egress=True,
      CidrBlock="0.0.0.0/0",
      PortRange={"From": 443, "To": 443},
    )
    print(f"[configured] NACL on private subnet {subnet_id}")
  except ClientError as e:
    if "NetworkAclEntryAlreadyExists" not in str(e):
      print(f"[skip]    NACL rules may already exist: {e}")


def _ensure_dynamodb_endpoint(ec2, vpc_id: str, route_table_id: str) -> str:
  eps = ec2.describe_vpc_endpoints(
    Filters=[
      {"Name": "vpc-id", "Values": [vpc_id]},
      {"Name": "service-name", "Values": ["com.amazonaws.*.dynamodb"]},
    ]
  )["VpcEndpoints"]
  if eps:
    return eps[0]["VpcEndpointId"]
  region = ec2.meta.region_name
  resp = ec2.create_vpc_endpoint(
    VpcId=vpc_id,
    ServiceName=f"com.amazonaws.{region}.dynamodb",
    RouteTableIds=[route_table_id],
    VpcEndpointType="Gateway",
  )
  ep_id = resp["VpcEndpoint"]["VpcEndpointId"]
  print(f"[created] DynamoDB VPC endpoint {ep_id}")
  return ep_id


def _ensure_s3_endpoint(ec2, vpc_id: str, route_table_id: str) -> str:
  eps = ec2.describe_vpc_endpoints(
    Filters=[
      {"Name": "vpc-id", "Values": [vpc_id]},
      {"Name": "service-name", "Values": ["com.amazonaws.*.s3"]},
    ]
  )["VpcEndpoints"]
  if eps:
    return eps[0]["VpcEndpointId"]
  region = ec2.meta.region_name
  resp = ec2.create_vpc_endpoint(
    VpcId=vpc_id,
    ServiceName=f"com.amazonaws.{region}.s3",
    RouteTableIds=[route_table_id],
    VpcEndpointType="Gateway",
  )
  ep_id = resp["VpcEndpoint"]["VpcEndpointId"]
  print(f"[created] S3 VPC endpoint {ep_id}")
  return ep_id


def _ensure_kms_endpoint(ec2, vpc_id: str, subnet_id: str, sg_id: str, region: str) -> str:
  eps = ec2.describe_vpc_endpoints(
    Filters=[
      {"Name": "vpc-id", "Values": [vpc_id]},
      {"Name": "service-name", "Values": [f"com.amazonaws.{region}.kms"]},
    ]
  )["VpcEndpoints"]
  if eps:
    return eps[0]["VpcEndpointId"]
  resp = ec2.create_vpc_endpoint(
    VpcId=vpc_id,
    ServiceName=f"com.amazonaws.{region}.kms",
    VpcEndpointType="Interface",
    SubnetIds=[subnet_id],
    SecurityGroupIds=[sg_id],
    PrivateDnsEnabled=True,
  )
  ep_id = resp["VpcEndpoint"]["VpcEndpointId"]
  print(f"[created] KMS VPC endpoint {ep_id}")
  return ep_id
