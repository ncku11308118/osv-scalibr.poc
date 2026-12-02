package main

import (
	"cmp"
	"context"
	"log"
	"os"
	"slices"

	scalibr "github.com/google/osv-scalibr"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	pl "github.com/google/osv-scalibr/plugin/list"
	"github.com/olekukonko/tablewriter"
	"github.com/olekukonko/tablewriter/renderer"
	"github.com/olekukonko/tablewriter/tw"
)

func main() {
	//#region 1. 載入外掛
	plugins, err := pl.FromNames([]string{
		"go",                 // go.mod
		"javascript",         // package.json, package-lock.json
		"sbom/spdx",          // *.spdx.json
		"sbom/cdx",           // *.cyclonedx.json
		"vulnmatch/osvlocal", // OSV 離線資料庫（下載）
		// "vulnmatch/osvdev",   // OSV 即時資料庫（呼叫）
	}, nil)

	if err != nil {
		log.Panic(err)
	}
	//#endregion

	//#region 2. 定義環境條件
	capabilities := &plugin.Capabilities{
		OS:            plugin.OSLinux,
		DirectFS:      true,
		RunningSystem: true,
		Network:       plugin.NetworkOnline, // Plugin 高度依賴遠端服務
		// Network:       plugin.NetworkOffline, // Plugin 支援離線掃描
	}
	//#endregion

	//#region 3. 設定掃描參數和目標路徑
	cfg := &scalibr.ScanConfig{
		ScanRoots: scalibrfs.RealFSScanRoots("."), // 目標路徑
		Plugins:   plugin.FilterByCapabilities(plugins, capabilities),
	}
	//#endregion

	//#region 4. 執行掃描
	results := scalibr.New().Scan(context.Background(), cfg)

	log.Println(len(results.Inventory.Packages), "packages found")
	slices.SortStableFunc(results.Inventory.PackageVulns, func(a, b *inventory.PackageVuln) int {
		return cmp.Or(
			cmp.Compare(a.Package.Name, b.Package.Name),
			cmp.Compare(a.Vulnerability.Id, b.Vulnerability.Id),
		)
	})
	//#endregion

	//#region 5. 製表
	table := tablewriter.NewTable(
		os.Stdout,
		tablewriter.WithRenderer(renderer.NewBlueprint(tw.Rendition{
			Settings: tw.Settings{Separators: tw.Separators{BetweenRows: tw.On}},
		})),
		tablewriter.WithConfig(tablewriter.Config{
			Header: tw.CellConfig{Alignment: tw.CellAlignment{Global: tw.AlignCenter}},
			Row: tw.CellConfig{
				Merging:   tw.CellMerging{Mode: tw.MergeHierarchical},
				Alignment: tw.CellAlignment{Global: tw.AlignLeft},
			},
		}),
	)

	table.Header([]string{
		"Package",
		"Vulnerability",
		"Severity",
	})

	for _, vuln := range results.Inventory.PackageVulns {
		for _, severity := range vuln.Vulnerability.Severity {
			table.Append([]string{
				vuln.Package.Name,
				vuln.Vulnerability.Id,
				severity.Score,
			})
		}
	}

	table.Render()
	//#endregion
}
