package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/dalurness/secretgate/internal/config"
	"github.com/spf13/cobra"
)

var storeName string

var setCmd = &cobra.Command{
	Use:   "set KEY VALUE",
	Short: "Set a secret value",
	Args:  cobra.ExactArgs(2),
	RunE:  runSet,
}

var getCmd = &cobra.Command{
	Use:   "get KEY",
	Short: "Get a secret value (disabled by default)",
	Args:  cobra.ExactArgs(1),
	RunE:  runGet,
}

var listCmd = &cobra.Command{
	Use:   "list",
	Short: "List secret keys",
	RunE:  runList,
}

var deleteCmd = &cobra.Command{
	Use:   "delete KEY",
	Short: "Delete a secret",
	Args:  cobra.ExactArgs(1),
	RunE:  runDelete,
}

var storesCmd = &cobra.Command{
	Use:   "stores",
	Short: "List configured stores",
	RunE:  runStores,
}

var listAll bool

func init() {
	setCmd.Flags().StringVar(&storeName, "store", "", "target store name")
	getCmd.Flags().StringVar(&storeName, "store", "", "target store name")
	listCmd.Flags().StringVar(&storeName, "store", "", "target store name")
	listCmd.Flags().BoolVar(&listAll, "all", false, "list from all stores")
	deleteCmd.Flags().StringVar(&storeName, "store", "", "target store name")

	rootCmd.AddCommand(setCmd)
	rootCmd.AddCommand(getCmd)
	rootCmd.AddCommand(listCmd)
	rootCmd.AddCommand(deleteCmd)
	rootCmd.AddCommand(storesCmd)
}

func adminURL(cfg *config.Config) string {
	return "http://" + cfg.Server.AdminAddr
}

func adminRequest(method, url string, body interface{}, cfg *config.Config) ([]byte, error) {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(data)
	}

	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	if cfg.Server.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Server.AdminToken)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to admin API: %w\nIs secretgate serve running?", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode >= 400 {
		var errResp map[string]string
		if json.Unmarshal(data, &errResp) == nil {
			if msg, ok := errResp["error"]; ok {
				return nil, fmt.Errorf("%s", msg)
			}
		}
		return nil, fmt.Errorf("admin API returned %d: %s", resp.StatusCode, string(data))
	}

	return data, nil
}

func loadConfig() (*config.Config, error) {
	return config.Load(configPath)
}

func runSet(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	url := adminURL(cfg) + "/admin/secrets/" + args[0]
	if storeName != "" {
		url += "?store=" + storeName
	}

	_, err = adminRequest(http.MethodPut, url, map[string]string{"value": args[1]}, cfg)
	if err != nil {
		return err
	}

	fmt.Println("OK")
	return nil
}

func runGet(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	url := adminURL(cfg) + "/admin/secrets/" + args[0]
	if storeName != "" {
		url += "?store=" + storeName
	}

	data, err := adminRequest(http.MethodGet, url, nil, cfg)
	if err != nil {
		return err
	}

	var resp map[string]string
	if err := json.Unmarshal(data, &resp); err != nil {
		return err
	}

	fmt.Println(resp["value"])
	return nil
}

func runList(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	url := adminURL(cfg) + "/admin/secrets"
	params := []string{}
	if storeName != "" {
		params = append(params, "store="+storeName)
	}
	if listAll {
		params = append(params, "all=true")
	}
	if len(params) > 0 {
		url += "?"
		for i, p := range params {
			if i > 0 {
				url += "&"
			}
			url += p
		}
	}

	data, err := adminRequest(http.MethodGet, url, nil, cfg)
	if err != nil {
		return err
	}

	if listAll {
		var resp map[string][]string
		if err := json.Unmarshal(data, &resp); err != nil {
			return err
		}
		for store, keys := range resp {
			fmt.Printf("[%s]\n", store)
			for _, k := range keys {
				fmt.Printf("  %s\n", k)
			}
		}
	} else {
		var resp struct {
			Keys []string `json:"keys"`
		}
		if err := json.Unmarshal(data, &resp); err != nil {
			return err
		}
		for _, k := range resp.Keys {
			fmt.Println(k)
		}
	}

	return nil
}

func runDelete(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	url := adminURL(cfg) + "/admin/secrets/" + args[0]
	if storeName != "" {
		url += "?store=" + storeName
	}

	_, err = adminRequest(http.MethodDelete, url, nil, cfg)
	if err != nil {
		return err
	}

	fmt.Println("OK")
	return nil
}

func runStores(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	data, err := adminRequest(http.MethodGet, adminURL(cfg)+"/admin/stores", nil, cfg)
	if err != nil {
		return err
	}

	var resp struct {
		Stores []string `json:"stores"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return err
	}

	for _, s := range resp.Stores {
		fmt.Println(s)
	}

	_ = os.Stdout.Sync()
	return nil
}
