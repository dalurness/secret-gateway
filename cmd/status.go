package cmd

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/spf13/cobra"
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Check daemon status",
	RunE:  runStatus,
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("secretgate %s\n", Version)
	},
}

func init() {
	rootCmd.AddCommand(statusCmd)
	rootCmd.AddCommand(versionCmd)
}

func runStatus(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	data, err := adminRequest(http.MethodGet, adminURL(cfg)+"/admin/status", nil, cfg)
	if err != nil {
		return err
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(data, &resp); err != nil {
		return err
	}

	fmt.Printf("Status: %s\n", resp["status"])

	if stores, ok := resp["stores"].([]interface{}); ok {
		fmt.Println("Stores:")
		for _, s := range stores {
			fmt.Printf("  %s\n", s)
		}
	}

	if agents, ok := resp["agents"].([]interface{}); ok {
		fmt.Println("Agents:")
		for _, a := range agents {
			fmt.Printf("  %s\n", a)
		}
	}

	return nil
}
