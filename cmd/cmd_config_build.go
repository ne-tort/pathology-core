package cmd

import (
	"context"
	"fmt"
	"os"

	"github.com/ne-tort/pathology-core/v2/config"
	hcore "github.com/ne-tort/pathology-core/v2/hcore"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/spf13/cobra"
)

var (
	clientSettingPath      string
	configPath             string
	defaultConfigs         config.ClientOptions = *config.DefaultClientOptions()
	commandBuildOutputPath string
	standaloneOptions      hcore.StandaloneOptions
	// standaloneCacheFile is run and build's --cache-file; see
	// standaloneConfigOptions.
	standaloneCacheFile bool
)

var commandBuild = &cobra.Command{
	Use:   "build [profile]",
	Short: "Print the config that run would start, from a config file or a subscription URL",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		// A wrong flag is a question about the usage; a profile that does not
		// build is not.
		cmd.SilenceUsage = true
		path, err := profileRef("build", args)
		if err != nil {
			return err
		}
		return build(path, clientSettingPath)
	},
}

var generateConfig = &cobra.Command{
	Use:   "gen",
	Short: "gen configuration",
	Run: func(cmd *cobra.Command, args []string) {
		ctx := libbox.BaseContext(nil)
		conf, err := hcore.GenerateConfig(ctx, &hcore.GenerateConfigRequest{
			Path: args[0],
		})
		if err != nil {
			log.Fatal(err)
		}
		log.Debug(string(conf.ConfigContent))
	},
}

func init() {
	commandBuild.Flags().StringVarP(&commandBuildOutputPath, "output", "o", "", "write result to file path instead of stdout")
	addHConfigFlags(commandBuild)
	addStandaloneFlags(commandBuild)

	mainCommand.AddCommand(commandBuild)
	mainCommand.AddCommand(generateConfig)
}

// build prints the config `run` would start for the same arguments, so that
// what is inspected is what runs: a file or a subscription URL, with the same
// repairs (see hcore.StandaloneOptions).
func build(path string, optionsPath string) error {
	ctx := libbox.BaseContext(nil)
	// The parser reports what it dropped on stdout; the config has to be the
	// only thing there.
	var current hcore.ConfigResult
	err := hcore.QuietStdout(func() error {
		var err error
		current, err = hcore.LoadStandaloneConfig(ctx, path, optionsPath, standaloneConfigOptions(), &standaloneOptions)
		return err
	})
	if err == nil {
		// What run hands the engine has to pass the engine's own check.
		var options *option.Options
		options, err = config.ReadSingOptions(ctx, &config.ReadOptions{Content: current.Config})
		if err == nil {
			err = config.CheckConfigOptions(ctx, options)
		}
	}
	if err != nil {
		return err
	}

	if commandBuildOutputPath == "" {
		os.Stdout.WriteString(current.Config)
		os.Stdout.WriteString("\n")
		return nil
	}
	target := outputPath(commandBuildOutputPath)
	if err := os.WriteFile(target, []byte(current.Config), 0o644); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "result successfully written to", target)
	return nil
}

func checkConfig(path string) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return libbox.CheckConfig(string(content))
}

func readConfigAt(ctx context.Context, path string) (*option.Options, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var options option.Options
	err = options.UnmarshalJSONContext(ctx, content)
	if err != nil {
		return nil, err
	}
	return &options, nil
}

func addHConfigFlags(commandRun *cobra.Command) {
	commandRun.Flags().StringVarP(&configPath, "config", "c", "", "proxy config path or url")
	commandRun.Flags().StringVarP(&clientSettingPath, "pathology", "d", "", "Client Setting JSON Path")
	commandRun.Flags().BoolVar(&defaultConfigs.EnableFullConfig, "full-config", false, "allows including tags other than output")
	commandRun.Flags().StringVar(&defaultConfigs.LogLevel, "log", "warn", "log level")
	commandRun.Flags().BoolVar(&defaultConfigs.InboundOptions.EnableTun, "tun", false, "Enable Tun")
	commandRun.Flags().BoolVar(&defaultConfigs.InboundOptions.EnableTunService, "tun-service", false, "Enable Tun Service")
	commandRun.Flags().BoolVar(&defaultConfigs.InboundOptions.SetSystemProxy, "system-proxy", false, "Enable System Proxy")
	commandRun.Flags().Uint16Var(&defaultConfigs.InboundOptions.MixedPort, "in-proxy-port", 12334, "Input Mixed Port")
	commandRun.Flags().BoolVar(&defaultConfigs.TLSTricks.EnableFragment, "fragment", false, "Enable Fragment")
	commandRun.Flags().StringVar(&defaultConfigs.TLSTricks.FragmentSize, "fragment-size", "2-4", "FragmentSize")
	commandRun.Flags().StringVar(&defaultConfigs.TLSTricks.FragmentSleep, "fragment-sleep", "2-4", "FragmentSleep")

	commandRun.Flags().BoolVar(&defaultConfigs.TLSTricks.EnablePadding, "padding", false, "Enable Padding")
	commandRun.Flags().StringVar(&defaultConfigs.TLSTricks.PaddingSize, "padding-size", "1300-1400", "PaddingSize")

	commandRun.Flags().BoolVar(&defaultConfigs.TLSTricks.MixedSNICase, "mixed-sni-case", false, "MixedSNICase")

	commandRun.Flags().StringSliceVar(&defaultConfigs.RemoteDnsServers, "dns-remote", []string{"local"}, "Remote DNS members (local, 1.1.1.1, https://1.1.1.1/dns-query)")
	commandRun.Flags().StringSliceVar(&defaultConfigs.DirectDnsServers, "dns-direct", []string{"1.1.1.1"}, "Direct DNS members (1.1.1.1, https://1.1.1.1/dns-query)")
	commandRun.Flags().StringVar(&defaultConfigs.ClashApiSecret, "web-secret", "", "Web Server Secret")
	commandRun.Flags().Uint16Var(&defaultConfigs.ClashApiPort, "web-port", 6756, "Web Server Port")
	commandRun.Flags().StringVar(&defaultConfigs.LogLevel, "log-level", "warn", "log level")
}

// profileRef is the profile a command was given: by -c, or as its only
// argument.
func profileRef(command string, args []string) (string, error) {
	if len(args) == 1 {
		return args[0], nil
	}
	if configPath == "" {
		return "", fmt.Errorf("pass a config file path or a subscription URL: %s -c <profile> (or %s <profile>)", command, command)
	}
	return configPath, nil
}

// standaloneConfigOptions is what run and build build with: the settings
// flags, with the cache file as --cache-file says. The other commands that
// share the flags keep the app's default.
func standaloneConfigOptions() *config.ClientOptions {
	options := defaultConfigs
	options.EnableCacheFile = standaloneCacheFile
	return &options
}

// addProfileFlags adds the flags that say how a profile is fetched and how
// forgiving the client is with it.
func addProfileFlags(command *cobra.Command) {
	command.Flags().StringVar(&standaloneOptions.RemoteTLS, "tls", "auto", "certificate check for an https subscription: auto (a self-signed one is accepted on control-plane links, as in the app), insecure (any certificate), verify")
	command.Flags().BoolVar(&standaloneOptions.Strict, "strict", false, "turn the repairs off: an option this build does not know costs its object and a dangling reference fails the start (the app's import behaviour)")
}

// addStandaloneFlags adds what run and build need beside the profile flags.
// The desktop app holds the default ports while it runs: every listener of
// the standalone client can be moved.
func addStandaloneFlags(command *cobra.Command) {
	addProfileFlags(command)
	// The cache file remembers the selected node, which nothing in the
	// standalone client changes, and it is one process per working directory —
	// the desktop app's, or a second instance's: off unless asked for.
	command.Flags().BoolVar(&standaloneCacheFile, "cache-file", false, "remember state in a local cache file (data/clash.db): the selected node, downloaded rule-sets")
	command.Flags().BoolVar(&standaloneOptions.IPv6Nodes, "ipv6-nodes", false, "keep the subscription's IPv6 nodes even when it does not advertise them (Profile-IPv6)")
	command.Flags().StringVar(&standaloneOptions.Select, "select", "", "use this node: the tag of a member of the profile's selector, as `build` lists them (the profile's own default otherwise)")
	command.Flags().Uint16Var(&standaloneOptions.APIPort, "api-port", hcore.DefaultStandaloneAPIPort, "local API port")
	command.Flags().Uint16Var(&defaultConfigs.InboundOptions.DirectPort, "direct-port", defaultConfigs.InboundOptions.DirectPort, "Direct (DNS) inbound port")
	command.Flags().Uint16Var(&defaultConfigs.InboundOptions.TProxyPort, "tproxy-port", defaultConfigs.InboundOptions.TProxyPort, "TProxy inbound port")
	command.Flags().Uint16Var(&defaultConfigs.InboundOptions.RedirectPort, "redirect-port", defaultConfigs.InboundOptions.RedirectPort, "Redirect inbound port")
}
