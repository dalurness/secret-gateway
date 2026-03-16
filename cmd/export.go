package cmd

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/dalurness/secretgate/internal/config"
	"github.com/spf13/cobra"
)

var exportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export key and encrypted secrets as tar.gz to stdout",
	RunE:  runExport,
}

var importCmd = &cobra.Command{
	Use:   "import ARCHIVE",
	Short: "Import key and encrypted secrets from tar.gz archive",
	Args:  cobra.ExactArgs(1),
	RunE:  runImport,
}

var exportStore string
var importForce bool

func init() {
	exportCmd.Flags().StringVar(&exportStore, "store", "", "store to export (default: first local store)")
	rootCmd.AddCommand(exportCmd)
	rootCmd.AddCommand(importCmd)
}

func runExport(cmd *cobra.Command, args []string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	var sc *config.StoreConfig
	if exportStore != "" {
		sc = config.FindStore(cfg, exportStore)
	} else {
		for i := range cfg.Stores {
			if cfg.Stores[i].Backend == "local" {
				sc = &cfg.Stores[i]
				break
			}
		}
	}

	if sc == nil {
		return fmt.Errorf("no local store found to export")
	}

	gw := gzip.NewWriter(os.Stdout)
	defer gw.Close()
	tw := tar.NewWriter(gw)
	defer tw.Close()

	// Add key file
	if err := addFileToTar(tw, sc.KeyPath, "key"); err != nil {
		return fmt.Errorf("adding key to archive: %w", err)
	}

	// Add encrypted secrets file
	if err := addFileToTar(tw, sc.Path, "secrets.enc"); err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("adding secrets to archive: %w", err)
		}
		// No secrets file yet — that's okay
	}

	return nil
}

func addFileToTar(tw *tar.Writer, filePath, archiveName string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		return err
	}

	header := &tar.Header{
		Name: archiveName,
		Mode: 0600,
		Size: stat.Size(),
	}

	if err := tw.WriteHeader(header); err != nil {
		return err
	}

	_, err = io.Copy(tw, f)
	return err
}

func runImport(cmd *cobra.Command, args []string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	var sc *config.StoreConfig
	for i := range cfg.Stores {
		if cfg.Stores[i].Backend == "local" {
			sc = &cfg.Stores[i]
			break
		}
	}
	if sc == nil {
		return fmt.Errorf("no local store found")
	}

	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gr.Close()

	tr := tar.NewReader(gr)

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		var destPath string
		switch header.Name {
		case "key":
			destPath = sc.KeyPath
		case "secrets.enc":
			destPath = sc.Path
		default:
			continue
		}

		// Check if file already exists
		if _, err := os.Stat(destPath); err == nil {
			fmt.Fprintf(os.Stderr, "File already exists: %s\n", destPath)
			fmt.Fprintf(os.Stderr, "Overwrite? [y/N] ")
			var answer string
			fmt.Scanln(&answer)
			if answer != "y" && answer != "Y" {
				fmt.Fprintf(os.Stderr, "Skipping %s\n", header.Name)
				continue
			}
		}

		dir := filepath.Dir(destPath)
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}

		outFile, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			return err
		}

		if _, err := io.Copy(outFile, tr); err != nil {
			outFile.Close()
			return err
		}
		outFile.Close()

		fmt.Fprintf(os.Stderr, "Imported: %s -> %s\n", header.Name, destPath)
	}

	return nil
}
