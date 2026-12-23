package api

import "testing"

func TestRequestAcceptsEveryClientType(t *testing.T) {
	e := newEnv(t)
	u := e.register("requests")
	path := "/api/projects/" + e.project(u) + "/requests"
	create := func(templates ...string) resp {
		return e.call("POST", path, u.token, map[string]any{"id": uuid(), "templates": templates, "publicKey": b64(91), "protectedPrivateKey": cipher(), "expiresInHours": 24})
	}
	e.expect(create("card"), 201, "card alone")
	e.expect(create("login", "hosting", "ssh", "ftp", "database", "domain", "cms", "social", "card", "note"), 201, "every type")
	e.expect(create("passport"), 400, "unknown type")
}
