package v1alpha1

import corev1 "k8s.io/api/core/v1"

// TLSConfig refers to TLS configuration.
// A client uses it to dial a server.
// A server uses it to accept callers.
type TLSConfig struct {
	// CACertSecret refers to the secret that contains the CA cert
	CACertSecret *corev1.SecretKeySelector `json:"caCertSecret,omitempty" protobuf:"bytes,1,opt,name=caCertSecret"`
	// ClientCertSecret refers to the secret that contains the client cert
	ClientCertSecret *corev1.SecretKeySelector `json:"clientCertSecret,omitempty" protobuf:"bytes,2,opt,name=clientCertSecret"`
	// ClientKeySecret refers to the secret that contains the client key
	ClientKeySecret *corev1.SecretKeySelector `json:"clientKeySecret,omitempty" protobuf:"bytes,3,opt,name=clientKeySecret"`
	// If true, skips creation of TLSConfig with certs and creates an empty TLSConfig. (Defaults to false)
	// +optional
	InsecureSkipVerify bool `json:"insecureSkipVerify,omitempty" protobuf:"varint,4,opt,name=insecureSkipVerify"`
	// Enabled indicates if TLS is enabled. Added for compatibility proposes for Brokers that needs TLS without key authentication
	// +optional
	Enabled bool `json:"enabled,omitempty" protobuf:"varint,5,opt,name=enabled"`
	// Spiffe configures TLS with short-lived SPIFFE X.509 SVIDs from the Workload API.
	// It cannot be combined with the Secret fields, enabled or insecureSkipVerify.
	// +optional
	Spiffe *SPIFFEConfig `json:"spiffe,omitempty" protobuf:"bytes,6,opt,name=spiffe"`
}

// SPIFFEConfig configures TLS with SVIDs from the SPIFFE Workload API.
// Our own identity and the trust bundle come from the Workload API.
type SPIFFEConfig struct {
	// SocketPath is the absolute path of the Workload API socket.
	SocketPath string `json:"socketPath" protobuf:"bytes,1,opt,name=socketPath"`
	// PeerSpiffeIDs lists the SPIFFE IDs we accept on the other side of the connection.
	// Used on a client connection, it validates the target server.
	// Used on a server connection, it validates the inbound caller.
	// Peer passes if it matches any entry.
	// In an entry, `*` matches any characters inside one path segment, never `/`.
	// A segment that is exactly `**` matches zero or more whole segments.
	// A trailing `/` is ignored. An entry with no wildcard is an exact match.
	// The trust domain may use `*`. Only lower case letters, digits, `.`, `-` and `_` are allowed there.
	// A `*` in the trust domain matches any characters, dots included, so `*.internal.tld` also matches `a.b.internal.tld`.
	// With a `*` trust domain, an ID from any trust domain that the Workload API holds a bundle for,
	// federated ones included, can match. The rest of the entry must still match.
	PeerSpiffeIDs []string `json:"peerSpiffeIds" protobuf:"bytes,2,rep,name=peerSpiffeIds"`
}
