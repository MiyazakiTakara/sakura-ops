package httpserver

import (
	"errors"
	"net/http"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/agents"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/hosts"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// registerAgents declares the agent identity routes (NEXT-017a). Mutations are session only (no token), need
// enrollment.manage globally and a fresh password confirmation, and recheck everything in their transaction. The read is scope-
// filtered (and, like every host read, open to host.read tokens): a host the caller may not read is a 404 like a missing one. Nothing here issues a certificate or returns one.
func (s *server) registerAgents(mux *http.ServeMux) {
	manage := Needs(authz.EnrollmentManage).WithReauth().NeedsAgentService()
	s.route(mux, "/api/v1/hosts/{host_id}/agent-identity", ep(http.MethodPost, manage, s.createAgentIdentity))
	s.route(mux, "/api/v1/hosts/{host_id}/agent",
		ep(http.MethodGet, Needs(authz.HostRead).InAnyScope().Hidden().WithToken().NeedsAgentService(), s.getHostAgent))
	s.route(mux, "/api/v1/agents/{agent_id}/revoke", ep(http.MethodPost, manage, s.revokeAgent))
	s.route(mux, "/api/v1/agents/{agent_id}/clear-freeze", ep(http.MethodPost, manage, s.clearAgentFreeze))
	s.route(mux, "/api/v1/agents/{agent_id}/certificates/{serial}/revoke", ep(http.MethodPost, manage, s.revokeAgentCertificate))
}

func (s *server) revokeAgentCertificate(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("agent_id")
	if !isUUID(id) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	var req apitypes.RevokeAgentRequest
	if !readJSON(w, r, &req) {
		return
	}
	res, err := s.agents.RevokeCertificate(r.Context(), s.actor(r, p, w), id, r.PathValue("serial"), string(req.Reason))
	if err != nil {
		s.writeAgentError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, apitypes.RevokeAgentCertificateResult{AgentId: res.AgentID, Serial: res.Serial, CertificatesRevoked: res.CertificatesRevoked, HostPolicyRev: int(res.HostPolicyRev)})
}

func toAPIIdentity(i agents.Identity) apitypes.AgentIdentity {
	out := apitypes.AgentIdentity{AgentId: i.AgentID, HostId: i.HostID, State: apitypes.AgentIdentityState(i.State), CreatedAt: i.CreatedAt, RevokedAt: i.RevokedAt}
	if i.RevokedReason != "" {
		r := apitypes.AgentRevokeReason(i.RevokedReason)
		out.RevokedReason = &r
	}
	return out
}

func toAPICert(c agents.Certificate) apitypes.AgentCertificate {
	out := apitypes.AgentCertificate{IssuerKeyId: c.IssuerKeyID, Serial: c.Serial, KeyFingerprint: c.KeyFingerprint,
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, IssuedAt: c.IssuedAt, RevokedAt: c.RevokedAt}
	if c.RevokedReason != "" {
		r := apitypes.AgentRevokeReason(c.RevokedReason)
		out.RevokedReason = &r
	}
	return out
}

func (s *server) writeAgentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, agents.ErrIdentityExists):
		writeError(w, http.StatusConflict, "identity_exists", "The host already has an active agent identity.")
	case errors.Is(err, agents.ErrNotFrozen):
		writeError(w, http.StatusConflict, "not_frozen", "The agent is not frozen.")
	case errors.Is(err, agents.ErrStreamLive):
		writeError(w, http.StatusConflict, "stream_live", "A stream of this agent is live. Stop the agent (or revoke its identity and re-enrol) before clearing the freeze.")
	case errors.Is(err, agents.ErrAlreadyRevoked):
		writeError(w, http.StatusConflict, "already_revoked", "The identity is already revoked.")
	case errors.Is(err, hosts.ErrRetired):
		writeError(w, http.StatusConflict, "host_retired", "The host is retired and cannot change.")
	case errors.Is(err, hosts.ErrInvalidState):
		writeError(w, http.StatusConflict, "invalid_state", "Not allowed in the current host state.")
	default:
		s.writeAdminError(w, err)
	}
}

func (s *server) createAgentIdentity(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := hostParam(w, r)
	if !ok {
		return
	}
	got, err := s.agents.CreateIdentity(r.Context(), s.actor(r, p, w), id)
	if err != nil {
		s.writeAgentError(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/hosts/"+got.HostID+"/agent")
	writeJSON(w, http.StatusCreated, toAPIIdentity(got))
}

func (s *server) getHostAgent(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := hostParam(w, r)
	if !ok {
		return
	}
	ds, err := s.agents.ForHost(r.Context(), authz.Visible(p.subject(), authz.HostRead), id)
	if err != nil {
		if !errors.Is(err, admin.ErrNotFound) {
			s.log.Error("agent identity read failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		}
		s.writeAgentError(w, err)
		return
	}
	out := apitypes.HostAgent{HostId: id, Identities: make([]apitypes.AgentIdentityDetail, 0, len(ds))}
	for _, d := range ds {
		item := apitypes.AgentIdentityDetail{Identity: toAPIIdentity(d.Identity), Certificates: make([]apitypes.AgentCertificate, 0, len(d.Certificates))}
		for _, c := range d.Certificates {
			item.Certificates = append(item.Certificates, toAPICert(c))
		}
		item.Connection = toAPIConnection(d.Connection)
		out.Identities = append(out.Identities, item)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) revokeAgent(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("agent_id")
	if !isUUID(id) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	var req apitypes.RevokeAgentRequest
	if !readJSON(w, r, &req) {
		return
	}
	res, err := s.agents.Revoke(r.Context(), s.actor(r, p, w), id, string(req.Reason))
	if err != nil {
		s.writeAgentError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, apitypes.RevokeAgentResult{Identity: toAPIIdentity(res.Identity), CertificatesRevoked: res.CertificatesRevoked, HostPolicyRev: int(res.HostPolicyRev)})
}

func toAPIConnection(c *agents.Connection) *apitypes.AgentConnection {
	if c == nil {
		return nil
	}
	out := &apitypes.AgentConnection{Status: apitypes.AgentConnectionStatus(c.Status), Epoch: int(c.Epoch), ConnectedAt: c.ConnectedAt, LastHeartbeatAt: c.LastHeartbeatAt,
		BootChangedAt: c.BootChangedAt, LastCloseAt: c.LastCloseAt, LastRejectAt: c.LastRejectAt, LastProbeAt: c.LastProbeAt, ProtocolMajor: c.ProtocolMajor, ProtocolMinor: c.ProtocolMinor}
	if c.FrozenReason != "" {
		fr := apitypes.AgentConnectionFrozenReasonDuplicateStream
		out.FrozenReason = &fr
		fc := apitypes.AgentConnectionFreezeCause(c.FrozenReason)
		out.FreezeCause = &fc
	}
	if c.AgentVersion != "" {
		out.AgentVersion = &c.AgentVersion
	}
	if c.LastCloseReason != "" {
		out.LastCloseReason = &c.LastCloseReason
	}
	if c.LastProbeOutcome != "" {
		po := apitypes.AgentConnectionLastProbeOutcome(c.LastProbeOutcome)
		out.LastProbeOutcome = &po
	}
	if c.LastRejectReason != "" {
		out.LastRejectReason = &c.LastRejectReason
	}
	return out
}

func (s *server) clearAgentFreeze(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("agent_id")
	if !isUUID(id) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	c, err := s.agents.ClearFreeze(r.Context(), s.actor(r, p, w), id)
	if err != nil {
		s.writeAgentError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAPIConnection(&c))
}
