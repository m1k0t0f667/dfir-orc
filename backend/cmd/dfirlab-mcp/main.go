// Command dfirlab-mcp is an MCP server (stdio) for DFIR Lab.
//
// Environment:
//
//	DFIRLAB_URL               e.g. http://hadriens-macbook-pro-1:8080
//	DFIRLAB_TOKEN             API token (dfl_…), made in DFIR Lab: account
//	                          menu, API tokens. The only way for an account
//	                          of the identity provider.
//	DFIRLAB_USERNAME          or: DFIR Lab account (an analyst is enough)
//	DFIRLAB_PASSWORD          and its password
//	DFIRLAB_MCP_DOWNLOAD_DIR  where downloaded files and collectors are saved
//	                          (default: ~/Downloads/dfirlab)
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hbriffaux/dfir-orc/backend/internal/mcpserver"
)

func main() {
	// stdout carries the MCP protocol: logs go to stderr only.
	log.SetOutput(os.Stderr)
	log.SetFlags(0)
	if len(os.Args) > 1 && (os.Args[1] == "-v" || os.Args[1] == "--version") {
		fmt.Println("dfirlab-mcp", mcpserver.Version)
		return
	}
	client, err := mcpserver.NewClient(os.Getenv("DFIRLAB_URL"), os.Getenv("DFIRLAB_TOKEN"), os.Getenv("DFIRLAB_USERNAME"), os.Getenv("DFIRLAB_PASSWORD"))
	if err != nil {
		log.Fatalf("dfirlab-mcp : %v", err)
	}
	dl := os.Getenv("DFIRLAB_MCP_DOWNLOAD_DIR")
	if dl == "" {
		if home, err := os.UserHomeDir(); err == nil {
			dl = filepath.Join(home, "Downloads", "dfirlab")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := mcpserver.New(client, mcpserver.Options{DownloadDir: dl})
	if err := srv.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
		log.Fatalf("dfirlab-mcp : %v", err)
	}
}
