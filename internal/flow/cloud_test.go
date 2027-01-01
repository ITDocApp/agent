package flow

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/itdocapp/agent/internal/remote"
	"github.com/itdocapp/agent/internal/tlsutil"
)

const vnetID = "/subscriptions/sub-1/resourceGroups/RG-Rete/providers/Microsoft.Network/virtualNetworks/vnet-hub"

// fakeARM answers like Azure Resource Manager: one enabled subscription
// (and a disabled one), VMs in two pages, one virtual network.
func fakeARM(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var paths []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer arm-token" {
			http.Error(w, "{}", http.StatusUnauthorized)
			return
		}
		paths = append(paths, r.URL.Path)
		base := "https://" + r.Host
		switch {
		case r.URL.Path == "/subscriptions":
			_, _ = w.Write([]byte(`{"value":[{"subscriptionId":"sub-1","state":"Enabled"},{"subscriptionId":"sub-2","state":"Disabled"}]}`))
		case r.URL.Path == "/subscriptions/sub-1/providers/Microsoft.Compute/virtualMachines" && r.URL.Query().Get("$skiptoken") == "":
			_, _ = w.Write([]byte(`{"value":[{"id":"/subscriptions/sub-1/resourceGroups/RG-App/providers/Microsoft.Compute/virtualMachines/vm-web01","name":"vm-web01",
				"properties":{"vmId":"0f4e6b1a-1111-4222-8333-444455556666","osProfile":{"computerName":"web01"},
				"storageProfile":{"imageReference":{"offer":"0001-com-ubuntu-server-jammy","sku":"22_04-lts-gen2"},"osDisk":{"osType":"Linux","diskSizeGB":30}},
				"instanceView":{"statuses":[{"code":"ProvisioningState/succeeded"},{"code":"PowerState/running"}]}}}],
				"nextLink":"` + base + `/subscriptions/sub-1/providers/Microsoft.Compute/virtualMachines?api-version=2024-07-01&$skiptoken=2"}`))
		case r.URL.Path == "/subscriptions/sub-1/providers/Microsoft.Compute/virtualMachines":
			_, _ = w.Write([]byte(`{"value":[{"id":"/subscriptions/sub-1/resourceGroups/RG-App/providers/Microsoft.Compute/virtualMachines/vm-db01","name":"vm-db01",
				"properties":{"vmId":"1f4e6b1a-1111-4222-8333-444455556666","storageProfile":{"osDisk":{"osType":"Windows","diskSizeGB":127}},
				"instanceView":{"statuses":[{"code":"PowerState/deallocated"}]}}}]}`))
		case r.URL.Path == "/subscriptions/sub-1/providers/Microsoft.Network/virtualNetworks":
			_, _ = w.Write([]byte(`{"value":[{"id":"` + vnetID + `","name":"vnet-hub","location":"westeurope",
				"properties":{"addressSpace":{"addressPrefixes":["10.10.0.0/16"]},"subnets":[
					{"id":"` + vnetID + `/subnets/snet-app","name":"snet-app","properties":{"addressPrefix":"10.10.1.0/24"}},
					{"id":"` + vnetID + `/subnets/GatewaySubnet","name":"GatewaySubnet","properties":{"addressPrefixes":["10.10.255.0/27"]}}]}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	return server, &paths
}

func TestAzureTemplate(t *testing.T) {
	arm, paths := fakeARM(t)
	defer arm.Close()
	login := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("scope") != "https://management.azure.com/.default" {
			http.Error(w, "{}", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"arm-token"}`))
	}))
	defer login.Close()
	client, _ := tlsutil.ClientFor(arm.URL, tlsutil.Fingerprint(arm.Certificate()), nil, 0)

	inventory, err := Read(context.Background(), systemTemplate(t, "azure"), Config{
		Name: "azure", Endpoint: arm.URL, HTTP: client,
		HostClient: hostClient(t, map[string]*httptest.Server{"login.microsoftonline.com": login}),
		Credential: remote.Credential{Kind: "oauth_client", Username: "app-1", Secret: map[string]string{"client_secret": "s"}, Options: map[string]any{"tenant_id": "tenant-1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range *paths {
		if strings.Contains(path, "sub-2") {
			t.Fatal("a disabled subscription was read")
		}
	}
	if len(inventory.VirtualMachines) != 2 {
		t.Fatalf("vms: %+v", inventory.VirtualMachines)
	}
	web, db := inventory.VirtualMachines[0], inventory.VirtualMachines[1]
	if web.Key != "azure:/subscriptions/sub-1/resourcegroups/rg-app/providers/microsoft.compute/virtualmachines/vm-web01" || web.Hostname != "web01" ||
		web.PowerState != "running" || *web.DiskGB != 30 || web.OSName != "0001-com-ubuntu-server-jammy 22_04-lts-gen2" || web.UUID != "0f4e6b1a-1111-4222-8333-444455556666" {
		t.Fatalf("web: %+v", web)
	}
	if db.PowerState != "stopped" || db.OSName != "Windows" {
		t.Fatalf("db: %+v", db)
	}
	if len(inventory.Networks) != 1 || inventory.Networks[0].AddressSpace[0] != "10.10.0.0/16" || inventory.Networks[0].Region != "westeurope" || inventory.Networks[0].Facts["resource_group"] != "RG-Rete" {
		t.Fatalf("networks: %+v", inventory.Networks)
	}
	network := inventory.Networks[0].Key
	if len(inventory.Subnets) != 2 || inventory.Subnets[0].NetworkKey != network || inventory.Subnets[0].Prefix != "10.10.1.0/24" || inventory.Subnets[1].Prefix != "10.10.255.0/27" {
		t.Fatalf("subnets: %+v (network %s)", inventory.Subnets, network)
	}
}
