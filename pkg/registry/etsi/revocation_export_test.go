package etsi_test

import (
	"github.com/sirosfoundation/go-trust/pkg/registry"
	"github.com/sirosfoundation/go-trust/pkg/registry/rpcert"
)

// revocationOff is for tests about other things than revocation.
var revocationOff = registry.RevocationSettings{Mode: rpcert.RevocationOff}
