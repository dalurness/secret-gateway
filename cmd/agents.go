package cmd

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/dalurness/secretgate/internal/acl"
	"github.com/spf13/cobra"
)

var agentsCmd = &cobra.Command{
	Use:   "agents",
	Short: "Manage agent ACLs",
}

var agentsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all agents",
	RunE:  runAgentsList,
}

var agentsShowCmd = &cobra.Command{
	Use:   "show AGENT_ID",
	Short: "Show agent details",
	Args:  cobra.ExactArgs(1),
	RunE:  runAgentsShow,
}

var agentsAddCmd = &cobra.Command{
	Use:   "add AGENT_ID",
	Short: "Add an agent",
	Args:  cobra.ExactArgs(1),
	RunE:  runAgentsAdd,
}

var agentsUpdateCmd = &cobra.Command{
	Use:   "update AGENT_ID",
	Short: "Update an agent's ACL",
	Args:  cobra.ExactArgs(1),
	RunE:  runAgentsUpdate,
}

var agentsRemoveCmd = &cobra.Command{
	Use:   "remove AGENT_ID",
	Short: "Remove an agent",
	Args:  cobra.ExactArgs(1),
	RunE:  runAgentsRemove,
}

var (
	allowSecrets []string
	allowOAuth   []string
)

func init() {
	agentsAddCmd.Flags().StringSliceVar(&allowSecrets, "allow", nil, "allowed secret references (e.g., key@store)")
	agentsAddCmd.Flags().StringSliceVar(&allowOAuth, "allow-oauth", nil, "allowed OAuth store names")
	agentsUpdateCmd.Flags().StringSliceVar(&allowSecrets, "allow", nil, "allowed secret references")
	agentsUpdateCmd.Flags().StringSliceVar(&allowOAuth, "allow-oauth", nil, "allowed OAuth store names")

	agentsCmd.AddCommand(agentsListCmd)
	agentsCmd.AddCommand(agentsShowCmd)
	agentsCmd.AddCommand(agentsAddCmd)
	agentsCmd.AddCommand(agentsUpdateCmd)
	agentsCmd.AddCommand(agentsRemoveCmd)

	rootCmd.AddCommand(agentsCmd)
}

func runAgentsList(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	data, err := adminRequest(http.MethodGet, adminURL(cfg)+"/admin/agents", nil, cfg)
	if err != nil {
		return err
	}

	var resp struct {
		Agents []acl.Agent `json:"agents"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return err
	}

	for _, a := range resp.Agents {
		fmt.Println(a.ID)
	}
	return nil
}

func runAgentsShow(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	data, err := adminRequest(http.MethodGet, adminURL(cfg)+"/admin/agents/"+args[0], nil, cfg)
	if err != nil {
		return err
	}

	var agent acl.Agent
	if err := json.Unmarshal(data, &agent); err != nil {
		return err
	}

	fmt.Printf("ID: %s\n", agent.ID)
	fmt.Println("Allowed secrets:")
	for _, s := range agent.AllowedSecrets {
		fmt.Printf("  %s\n", s)
	}
	fmt.Println("Allowed OAuth:")
	for _, o := range agent.AllowedOAuth {
		fmt.Printf("  %s\n", o)
	}
	return nil
}

func runAgentsAdd(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	agent := acl.Agent{
		ID:             args[0],
		AllowedSecrets: allowSecrets,
		AllowedOAuth:   allowOAuth,
	}

	_, err = adminRequest(http.MethodPost, adminURL(cfg)+"/admin/agents", agent, cfg)
	if err != nil {
		return err
	}

	fmt.Println("OK")
	return nil
}

func runAgentsUpdate(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	agent := acl.Agent{
		ID:             args[0],
		AllowedSecrets: allowSecrets,
		AllowedOAuth:   allowOAuth,
	}

	_, err = adminRequest(http.MethodPut, adminURL(cfg)+"/admin/agents/"+args[0], agent, cfg)
	if err != nil {
		return err
	}

	fmt.Println("OK")
	return nil
}

func runAgentsRemove(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	_, err = adminRequest(http.MethodDelete, adminURL(cfg)+"/admin/agents/"+args[0], nil, cfg)
	if err != nil {
		return err
	}

	fmt.Println("OK")
	return nil
}
