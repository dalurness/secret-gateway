package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/dalurness/secretgate/internal/config"
	"github.com/dalurness/secretgate/internal/store"
	"github.com/spf13/cobra"
)

var rotateCmd = &cobra.Command{
	Use:   "rotate-key",
	Short: "Generate a new encryption key and re-encrypt secrets",
	RunE:  runRotateKey,
}

var rotateStore string

func init() {
	rotateCmd.Flags().StringVar(&rotateStore, "store", "", "store to rotate (default: first local store)")
	rootCmd.AddCommand(rotateCmd)
}

func runRotateKey(cmd *cobra.Command, args []string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	var sc *config.StoreConfig
	if rotateStore != "" {
		sc = config.FindStore(cfg, rotateStore)
	} else {
		for i := range cfg.Stores {
			if cfg.Stores[i].Backend == "local" {
				sc = &cfg.Stores[i]
				break
			}
		}
	}

	if sc == nil {
		return fmt.Errorf("no local store found to rotate")
	}

	if sc.Backend != "local" {
		return fmt.Errorf("can only rotate keys for local stores")
	}

	// Generate new key at a temporary path
	newKeyPath := sc.KeyPath + ".new"
	if err := store.GenerateKey(newKeyPath); err != nil {
		return fmt.Errorf("generating new key: %w", err)
	}

	ls := store.NewLocalStore(sc.Name, sc.Path, sc.KeyPath)

	// Re-encrypt with new key
	if err := ls.ReEncrypt(newKeyPath); err != nil {
		os.Remove(newKeyPath)
		return fmt.Errorf("re-encrypting: %w", err)
	}

	// Backup old key
	backupPath := sc.KeyPath + ".bak"
	if err := os.Rename(sc.KeyPath, backupPath); err != nil {
		return fmt.Errorf("backing up old key: %w", err)
	}

	// Move new key into place
	if err := os.Rename(newKeyPath, sc.KeyPath); err != nil {
		// Try to restore backup
		os.Rename(backupPath, sc.KeyPath)
		return fmt.Errorf("installing new key: %w", err)
	}

	fmt.Printf("Key rotated successfully for store %q\n", sc.Name)
	fmt.Printf("Old key backed up to: %s\n", filepath.Base(backupPath))
	return nil
}
