// Command caddy is a minimal Caddy build with this module for the browser
// end-to-end tests (no xcaddy required).
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	_ "github.com/caddyserver/caddy/v2/modules/standard"

	_ "github.com/RobinGru/caddy_protector/v2"
)

func main() {
	caddycmd.Main()
}
