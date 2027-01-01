package api

import "encoding/json"

// Registration is what the agent tells about itself.
type Registration struct {
	PublicKey string `json:"public_key"`
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Version   string `json:"version"`
}

// Registered is ITDoc's answer.
type Registered struct {
	InstallationID       string `json:"installation_id"`
	PublicKeyFingerprint string `json:"public_key_fingerprint"`
}

// RemoteConfig is everything the agent does, as configured in ITDoc.
type RemoteConfig struct {
	Version        string             `json:"version"`
	Agent          AgentSettings      `json:"agent"`
	Scopes         []Scope            `json:"scopes"`
	Templates      []Template         `json:"templates"`
	MonitorTargets []MonitorTarget    `json:"monitor_targets"`
	CollectTargets []CollectTarget    `json:"collect_targets"`
	ConfigBackups  []ConfigBackup     `json:"config_backups"`
	Integrations   []Integration      `json:"integrations"`
	Credentials    []SealedCredential `json:"credentials"`
}

// Integration is a system the agent reads with a template (see package
// flow). The address and the trusted certificate come only from ITDoc.
type Integration struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Template        json.RawMessage `json:"template"`
	Endpoint        string          `json:"endpoint"`
	CredentialID    string          `json:"credential_id"`
	IntervalMinutes int             `json:"interval_minutes"`
	TLSFingerprint  *string         `json:"tls_fingerprint"`
	Options         map[string]any  `json:"options"`
	RunRequestedAt  *string         `json:"run_requested_at"`
	LastRunAt       *string         `json:"last_run_at"`
	// CheckAddress: a system on site given by name. The agent reads it only
	// when the name resolves to an address inside its networks.
	CheckAddress bool `json:"check_address"`
}

// PendingIntegrations: integrations to read now and tests to run.
type PendingIntegrations struct {
	// ConfigChanged: a system given by name became this agent's (it found it
	// in its networks first): the next configuration carries its credential.
	ConfigChanged bool              `json:"config_changed"`
	Runs          []string          `json:"runs"`
	Tests         []IntegrationTest `json:"tests"`
}

// IntegrationTest is a test reading of an integration with a template
// (perhaps not saved yet): the agent sends the trace and the inventory back.
type IntegrationTest struct {
	ID            string          `json:"id"`
	IntegrationID string          `json:"integration_id"`
	Template      json.RawMessage `json:"template"`
	// Current values: the configuration may be older than the test.
	Endpoint       string         `json:"endpoint"`
	TLSFingerprint *string        `json:"tls_fingerprint"`
	Options        map[string]any `json:"options"`
}

type IntegrationTestReport struct {
	Status               string     `json:"status"` // completed | failed
	Error                string     `json:"error,omitempty"`
	PresentedFingerprint string     `json:"presented_fingerprint,omitempty"`
	Trace                any        `json:"trace"`
	Inventory            *Inventory `json:"inventory,omitempty"`
}

// Inventory is what one reading of a system found, in the same shape for
// every system. Keys are stable in the system and unique across systems.
type Inventory struct {
	Clusters        []InventoryCluster `json:"clusters,omitempty"`
	Hosts           []InventoryHost    `json:"hosts,omitempty"`
	VirtualMachines []InventoryVM      `json:"virtual_machines,omitempty"`
	NetworkDevices  []InventoryDevice  `json:"network_devices,omitempty"`
	People          []InventoryPerson  `json:"people,omitempty"`
	Devices         []InventoryHost    `json:"devices,omitempty"`
	Networks        []InventoryNetwork `json:"networks,omitempty"`
	Subnets         []InventorySubnet  `json:"subnets,omitempty"`
}

// InventoryNetwork is a virtual network of a cloud (Azure VNet, AWS or
// Google VPC): a VRF in ITDoc.
type InventoryNetwork struct {
	Key          string            `json:"key"`
	Name         string            `json:"name,omitempty"`
	AddressSpace []string          `json:"address_space,omitempty"`
	Region       string            `json:"region,omitempty"`
	Facts        map[string]string `json:"facts,omitempty"`
}

// InventorySubnet is a subnet of a virtual network: an IP prefix.
type InventorySubnet struct {
	Key        string            `json:"key"`
	NetworkKey string            `json:"network_key,omitempty"`
	Name       string            `json:"name,omitempty"`
	Prefix     string            `json:"prefix"`
	Gateway    string            `json:"gateway,omitempty"`
	Facts      map[string]string `json:"facts,omitempty"`
}

// InventoryPerson is an account of a directory (Active Directory, Entra
// ID). MatchKeys are the keys the same person has in other directories
// (the SID of the AD account it is synchronized from): an exact match.
// ProbableKeys (an email address) only suggest one.
type InventoryPerson struct {
	Key          string   `json:"key"`
	MatchKeys    []string `json:"match_keys,omitempty"`
	ProbableKeys []string `json:"probable_keys,omitempty"`
	FirstName    string   `json:"first_name,omitempty"`
	LastName     string   `json:"last_name,omitempty"`
	DisplayName  string   `json:"display_name,omitempty"`
	Email        string   `json:"email,omitempty"`
	Phone        string   `json:"phone,omitempty"`
	MobilePhone  string   `json:"mobile_phone,omitempty"`
	JobTitle     string   `json:"job_title,omitempty"`
	Department   string   `json:"department,omitempty"`
	EmployeeCode string   `json:"employee_code,omitempty"`
	Company      string   `json:"company,omitempty"`
	Account      string   `json:"account,omitempty"`
	Active       *bool    `json:"active,omitempty"`
	// Synced: the account is a copy of one in another directory (Entra ID
	// users synchronized from AD), whose values win.
	Synced *bool             `json:"synced,omitempty"`
	Facts  map[string]string `json:"facts,omitempty"`
}

// Size is the number of objects; a network device counts its lists too,
// so a chunk of large switches stays small.
func (i Inventory) Size() int {
	size := len(i.Clusters) + len(i.Hosts) + len(i.VirtualMachines) + len(i.People) + len(i.Devices) + len(i.Networks) + len(i.Subnets)
	for _, device := range i.NetworkDevices {
		size += device.Size()
	}
	return size
}

// InventoryDevice is a switch, router or firewall with its ports, VLANs and
// LLDP/CDP neighbors.
type InventoryDevice struct {
	Key          string               `json:"key"`
	Name         string               `json:"name,omitempty"`
	Hostname     string               `json:"hostname,omitempty"`
	IPAddress    string               `json:"ip_address,omitempty"`
	Manufacturer string               `json:"manufacturer,omitempty"`
	Model        string               `json:"model,omitempty"`
	SerialNumber string               `json:"serial_number,omitempty"`
	OSName       string               `json:"os_name,omitempty"`
	Facts        map[string]string    `json:"facts,omitempty"`
	Interfaces   []InventoryInterface `json:"interfaces,omitempty"`
	VLANs        []InventoryVLAN      `json:"vlans,omitempty"`
	Neighbors    []InventoryNeighbor  `json:"neighbors,omitempty"`
}

func (d InventoryDevice) Size() int {
	return 1 + (len(d.Interfaces)+len(d.VLANs)+len(d.Neighbors))/50
}

type InventoryInterface struct {
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	MAC          string `json:"mac,omitempty"`
	SpeedMbps    *int   `json:"speed_mbps,omitempty"`
	MTU          *int   `json:"mtu,omitempty"`
	Enabled      *bool  `json:"enabled,omitempty"`
	OperUp       *bool  `json:"oper_up,omitempty"`
	Mode         string `json:"mode,omitempty"` // access | trunk
	UntaggedVLAN *int   `json:"untagged_vlan,omitempty"`
	TaggedVLANs  []int  `json:"tagged_vlans,omitempty"`
	LAG          string `json:"lag,omitempty"`
}

type InventoryVLAN struct {
	VID  int    `json:"vid"`
	Name string `json:"name,omitempty"`
}

type InventoryNeighbor struct {
	Interface  string `json:"interface"`
	RemoteName string `json:"remote_name,omitempty"`
	RemotePort string `json:"remote_port,omitempty"`
	ChassisID  string `json:"chassis_id,omitempty"`
	RemoteIP   string `json:"remote_ip,omitempty"`
}

type InventoryCluster struct {
	Key           string            `json:"key"`
	Name          string            `json:"name,omitempty"`
	ManagementURL string            `json:"management_url,omitempty"`
	Facts         map[string]string `json:"facts,omitempty"`
}

type InventoryHost struct {
	Key          string `json:"key"`
	ClusterKey   string `json:"cluster_key,omitempty"`
	Name         string `json:"name,omitempty"`
	Hostname     string `json:"hostname,omitempty"`
	IPAddress    string `json:"ip_address,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"`
	SerialNumber string `json:"serial_number,omitempty"`
	OSName       string `json:"os_name,omitempty"`
	// Devices only: workstation, notebook, mobile, server; and the account
	// of the person who uses it (a key of the people of the same source).
	DeviceType  string            `json:"device_type,omitempty"`
	PrimaryUser string            `json:"primary_user,omitempty"`
	Facts       map[string]string `json:"facts,omitempty"`
}

type InventoryVM struct {
	Key        string `json:"key"`
	HostKey    string `json:"host_key,omitempty"`
	ClusterKey string `json:"cluster_key,omitempty"`
	Name       string `json:"name,omitempty"`
	Hostname   string `json:"hostname,omitempty"`
	UUID       string `json:"uuid,omitempty"`
	VCPUs      *int   `json:"vcpus,omitempty"`
	MemoryMB   *int   `json:"memory_mb,omitempty"`
	DiskGB     *int   `json:"disk_gb,omitempty"`
	PowerState string `json:"power_state,omitempty"` // running | stopped | suspended | unknown
	OSName     string `json:"os_name,omitempty"`
}

// ConfigBackup is a device whose configuration the agent saves. The driver
// names a command fixed in the agent: ITDoc never sends commands.
type ConfigBackup struct {
	TargetID        string  `json:"target_id"`
	ItemID          string  `json:"item_id"`
	Host            string  `json:"host"`
	Driver          string  `json:"driver"`
	CredentialID    string  `json:"credential_id"`
	IntervalMinutes int     `json:"interval_minutes"`
	MaskSecrets     bool    `json:"mask_secrets"`
	LastSHA256      *string `json:"last_sha256"`
	RunRequestedAt  *string `json:"run_requested_at"`
}

// ConfigBackupReport is what the agent read, or why it could not.
type ConfigBackupReport struct {
	TargetID      string `json:"target_id"`
	Status        string `json:"status"` // ok | failed
	SHA256        string `json:"sha256,omitempty"`
	ContentBase64 string `json:"content_base64,omitempty"`
	Error         string `json:"error,omitempty"`
}

// ConfigBackupResult tells whether a new version was stored.
type ConfigBackupResult struct {
	Changed    bool    `json:"changed"`
	SnapshotID *string `json:"snapshot_id"`
}

type AgentSettings struct {
	InstallationID      string `json:"installation_id"`
	PollIntervalSeconds int    `json:"poll_interval_seconds"`
	AutoUpdate          bool   `json:"auto_update"`
	UpdateChannel       string `json:"update_channel"`
}

// Scope is one network to scan.
type Scope struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name"`
	CIDRs                  []string `json:"cidrs"`
	Excluded               []string `json:"excluded"`
	DNSServers             []string `json:"dns_servers"`
	ResolveNetBIOS         bool     `json:"resolve_netbios"`
	TCPPorts               []int    `json:"tcp_ports"`
	CredentialIDs          []string `json:"credential_ids"`
	ScanIntervalMinutes    int      `json:"scan_interval_minutes"`
	MonitorIntervalSeconds int      `json:"monitor_interval_seconds"`
}

// Template says what to read from a device and on which devices.
type Template struct {
	ID       string            `json:"id"`
	Key      *string           `json:"key"`
	Name     string            `json:"name"`
	Protocol string            `json:"protocol"`
	Vendor   *string           `json:"vendor"`
	Priority int               `json:"priority"`
	Match    TemplateMatch     `json:"match"`
	Fields   []json.RawMessage `json:"fields"`
}

type TemplateMatch struct {
	SysObjectIDPrefixes []string `json:"sys_object_id_prefixes"`
	SysDescrPattern     *string  `json:"sys_descr_pattern"`
	MacVendors          []string `json:"mac_vendors"`
}

// UnmarshalJSON accepts the empty match the API sends as [] (a PHP empty array).
func (m *TemplateMatch) UnmarshalJSON(raw []byte) error {
	if string(raw) == "[]" || string(raw) == "null" {
		*m = TemplateMatch{}
		return nil
	}
	type plain TemplateMatch
	return json.Unmarshal(raw, (*plain)(m))
}

// MonitorTarget is a linked device whose presence the agent checks.
type MonitorTarget struct {
	DeviceID string   `json:"device_id"`
	ScopeID  *string  `json:"scope_id"`
	IP       *string  `json:"ip"`
	MACs     []string `json:"macs"`
}

// CollectTarget is a device the agent reads directly by address: one with
// its own credentials, or one added by hand (also outside every network).
type CollectTarget struct {
	DeviceID      string   `json:"device_id"`
	ScopeID       *string  `json:"scope_id"`
	IP            string   `json:"ip"`
	CredentialIDs []string `json:"credential_ids"` // its own first, then its network's
	// TemplateIDs are collection templates chosen by hand: only these run on
	// the device, whatever they match. Empty: the ones that match it.
	TemplateIDs     []string `json:"template_ids"`
	TCPPorts        []int    `json:"tcp_ports"`
	IntervalMinutes int      `json:"interval_minutes"`
}

// CollectionReport is what was read on one CollectTarget.
type CollectionReport struct {
	DeviceID  string `json:"device_id"`
	Reachable bool   `json:"reachable"`
	Observation
}

// SealedCredential is a device credential only this agent can open.
type SealedCredential struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Sealed string `json:"sealed"`
}

// Observation is one device seen on the network.
type Observation struct {
	IP          string            `json:"ip,omitempty"`
	MACs        []ObservedMAC     `json:"macs,omitempty"`
	DNSName     string            `json:"dns_name,omitempty"`
	NetBIOSName string            `json:"netbios_name,omitempty"`
	RTTMs       *int              `json:"rtt_ms,omitempty"`
	OpenPorts   []int             `json:"open_ports,omitempty"`
	SNMP        map[string]string `json:"snmp,omitempty"`
	Collected   map[string]any    `json:"collected,omitempty"`
	// CollectionAttempted is true when device credentials were tried on it.
	CollectionAttempted bool `json:"collection_attempted,omitempty"`
	// CredentialsUsed are the credentials that gave access.
	CredentialsUsed []string `json:"credentials_used,omitempty"`
	// TemplatesUsed are the collection templates that gave values.
	TemplatesUsed []string `json:"templates_used,omitempty"`
}

type ObservedMAC struct {
	MAC    string `json:"mac"`
	Vendor string `json:"vendor,omitempty"`
}

// IngestResult is ITDoc's answer for one observation.
type IngestResult struct {
	Index    int    `json:"index"`
	Result   string `json:"result"`
	DeviceID string `json:"device_id,omitempty"`
	Message  string `json:"message,omitempty"`
}

// Check is the outcome of one presence check.
type Check struct {
	DeviceID string `json:"device_id"`
	Online   bool   `json:"online"`
	RTTMs    *int   `json:"rtt_ms,omitempty"`
}

// Release is an update offered by ITDoc (relayed from the release manifest).
type Release struct {
	Available bool   `json:"available"`
	Version   string `json:"version"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}
