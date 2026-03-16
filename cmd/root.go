package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	configPath string
	Version    = "dev"
)

var rootCmd = &cobra.Command{
	Use:   "secretgate",
	Short: "Agent Secret Gateway — secure secret proxy for autonomous agents",
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&configPath, "config", "", "config file path (default ~/.config/secretgate/config.toml)")
}
