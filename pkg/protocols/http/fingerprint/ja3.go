package fingerprint

import (
	utls "github.com/refraction-networking/utls"

	"github.com/projectdiscovery/fastdialer/fastdialer/ja3"
)

// parseJA3 converts a full JA3 string into a utls ClientHello spec. It is a
// thin wrapper over fastdialer's parser kept in one place so the rest of the
// package depends only on the impersonate identity type.
func parseJA3(ja3String string) (*utls.ClientHelloSpec, error) {
	return ja3.ParseWithJa3(ja3String)
}
