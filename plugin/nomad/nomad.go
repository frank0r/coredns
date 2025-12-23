package nomad

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/metrics"
	"github.com/coredns/coredns/plugin/pkg/dnsutil"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/coredns/coredns/request"

	"github.com/hashicorp/nomad/api"
	"github.com/miekg/dns"
)

const pluginName = "nomad"

var (
	log        = clog.NewWithPlugin(pluginName)
	defaultTTL = 30
)

type Nomad struct {
	Next plugin.Handler

	ttl     uint32
	Zone    string
	clients []*api.Client
	current int
	filter  string
}

func (n *Nomad) Name() string {
	return pluginName
}

func (n Nomad) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	state := request.Request{W: w, Req: r}

	qname, originalQName, err := processQName(state.Name(), n.Zone)
	if err != nil {
		log.Errorf("Failed to process qname: %s, zone: %s, error: %v", state.Name(), n.Zone, err)
		return plugin.NextOrFailure(n.Name(), n.Next, ctx, w, r)
	}
	log.Infof("DNS Request: qname=%s, originalQName=%s, qtype=%s, client=%s",
		qname, originalQName, dns.TypeToString[state.QType()], state.IP())

	namespace, serviceName, tags, err := extractNamespaceAndService(qname)
	if err != nil {
		log.Errorf("Failed to extract namespace and service from qname: %s, error: %v", qname, err)
		return plugin.NextOrFailure(n.Name(), n.Next, ctx, w, r)
	}

	needHealthy := false
	// 判断serviceName 是否以_stok_结尾
	if strings.HasSuffix(serviceName, "_stok_") {
		serviceName = strings.TrimSuffix(serviceName, "_stok_")
		needHealthy = true
	}
	// srv 的 target 只能是 fqdn。。
	// needSrvA := false
	// if strings.HasSuffix(serviceName, "_srva_") {
	// 	serviceName = strings.TrimSuffix(serviceName, "_srva_")
	// 	needSrvA = true
	// }
	baseSuffix := namespace + strings.TrimPrefix(originalQName, qname)
	log.Infof("Processed query: original=%s, base=%s, baseSuffix=%s, service=%s, namespace=%s",
		originalQName, qname, baseSuffix, serviceName, namespace)

	m, header := initializeMessage(state, n.ttl)

	svcRegistrations, _, err := fetchServiceRegistrations(n, serviceName, namespace, needHealthy, tags)
	// log.Infof("[nomad] svcRegistrations: %v, err: %v", svcRegistrations, err)
	if err != nil {
		log.Errorf("Failed to fetch service registrations: %v", err)
		return handleServiceLookupError(w, m, ctx, namespace)
	}

	if len(svcRegistrations) == 0 {
		// errNoItems := errors.New("NXDOMAIN")
		// Return NXDOMAIN for no match
		// return dns.RcodeNameError, errNoItems
		return handleResponseError(n, w, m, originalQName, n.ttl, ctx, namespace, err)
	}

	if err := addServiceResponses(m, svcRegistrations, header, state.QType(), originalQName, n.ttl, baseSuffix); err != nil {
		// requestFailedCount.WithLabelValues(metrics.WithServer(ctx), namespace).Inc()
		// nodata
		// return dns.RcodeServerFailure, err
		return handleResponseError(n, w, m, originalQName, n.ttl, ctx, namespace, err)
	}

	err = w.WriteMsg(m)

	if err != nil {
		log.Errorf("Failed to write DNS response: %v", err)
	} else {
		log.Infof("DNS Response sent: qname=%s, answers=%d, rcode=%s",
			state.Name(), len(m.Answer), dns.RcodeToString[m.Rcode])
	}

	requestSuccessCount.WithLabelValues(metrics.WithServer(ctx), namespace).Inc()
	return dns.RcodeSuccess, err
}

// filterHealthyServices 并行检查所有服务的健康状态，只返回健康检查状态为 "success" 的服务
func filterHealthyServices(client *api.Client, registrations []*api.ServiceRegistration, namespace string) []*api.ServiceRegistration {
	if len(registrations) == 0 {
		return registrations
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	healthyRegistrations := make([]*api.ServiceRegistration, 0, len(registrations))

	for _, reg := range registrations {
		wg.Add(1)
		go func(registration *api.ServiceRegistration) {
			defer wg.Done()

			// 检查服务是否健康
			if isServiceHealthy(client, registration, namespace) {
				mu.Lock()
				healthyRegistrations = append(healthyRegistrations, registration)
				mu.Unlock()
			}
		}(reg)
	}

	wg.Wait()

	log.Infof("Health check completed: total=%d, healthy=%d", len(registrations), len(healthyRegistrations))
	return healthyRegistrations
}

// isServiceHealthy 检查单个服务的健康状态
func isServiceHealthy(client *api.Client, registration *api.ServiceRegistration, namespace string) bool {
	// 获取服务的分配ID（Allocation ID）
	allocationID := registration.AllocID
	if allocationID == "" {
		log.Warningf("No allocation ID found for service: %s, ID: %s", registration.ServiceName, registration.ID)
		return false
	}

	// 调用 Nomad API 获取健康检查状态
	queryOpts := &api.QueryOptions{
		Namespace: namespace,
	}

	checks, err := client.Allocations().Checks(allocationID, queryOpts)
	if err != nil {
		log.Errorf("Failed to get health checks for allocation %s, service %s: %v",
			allocationID, registration.ServiceName, err)
		return false
	}

	// 检查指定的健康检查是否都成功
	for _, check := range checks {
		if check.Service != registration.ServiceName {
			continue
		}
		if check.Status != "success" {
			log.Infof("Service %s (ID: %s) has unhealthy check: %s (status: %s)",
				registration.ServiceName, registration.ID, check.Check, check.Status)
			return false
		}
	}

	log.Debugf("Service %s (ID: %s) is healthy", registration.ServiceName, registration.ID)
	return true
}

func processQName(qname, zone string) (string, string, error) {
	original := dns.Fqdn(qname)
	base, err := dnsutil.TrimZone(original, dns.Fqdn(zone))
	return base, original, err
}

func extractNamespaceAndService(qname string) (namespace string, serviceName string, tags []string, err error) {
	qnameSplit := dns.SplitDomainName(qname)
	if len(qnameSplit) < 2 {
		return "", "", nil, fmt.Errorf("invalid query name")
	}
	slices.Reverse(qnameSplit)
	if len(qnameSplit) > 2 {
		tags = qnameSplit[2:]
	}

	return qnameSplit[0], qnameSplit[1], tags, nil
}

func initializeMessage(state request.Request, ttl uint32) (*dns.Msg, dns.RR_Header) {
	m := new(dns.Msg)
	m.SetReply(state.Req)
	m.Authoritative, m.Compress, m.Rcode = true, true, dns.RcodeSuccess

	header := dns.RR_Header{
		Name:   state.QName(),
		Rrtype: state.QType(),
		Class:  dns.ClassINET,
		Ttl:    ttl,
	}

	return m, header
}

func fetchServiceRegistrations(n Nomad, serviceName, namespace string, needHealthy bool, tags []string) ([]*api.ServiceRegistration, *api.QueryMeta, error) {
	log.Infof("Looking up record for svc: %s namespace: %s, needHealthy: %v, tags: %v", serviceName, namespace, needHealthy, tags)

	filter := n.filter

	if len(tags) > 0 {
		// 使用类似 JS array.map 的操作
		tagConditions := make([]string, len(tags))
		for i, tag := range tags {
			tagConditions[i] = fmt.Sprintf("(Tags contains \"%s\")", tag)
		}
		if n.filter != "" {
			tagConditions = append(tagConditions, fmt.Sprintf("(%s)", n.filter))
		}
		tagsFilter := strings.Join(tagConditions, " and ")
		filter = tagsFilter
	}

	queryOpts := &api.QueryOptions{
		Namespace: namespace,
		Filter:    filter,
	}

	log.Infof("Nomad API Request: service=%s, namespace=%s, filter=%s", serviceName, namespace, filter)

	nc, err := n.getClient()
	if err != nil {
		log.Errorf("Failed to get Nomad client: %v", err)
		return nil, nil, err
	}

	registrations, meta, err := nc.Services().Get(serviceName, queryOpts)

	if err != nil {
		log.Errorf("Nomad API Error: service=%s, namespace=%s, error=%v", serviceName, namespace, err)
	} else {
		log.Infof("Nomad API Response: service=%s, namespace=%s, count=%d, index=%d",
			serviceName, namespace, len(registrations), meta.LastIndex)

		if needHealthy {
			// 并行检查所有服务的健康状态
			healthyRegistrations := filterHealthyServices(nc, registrations, namespace)

			for i, reg := range healthyRegistrations {
				log.Infof("Healthy Service Registration %d: ID=%s, Name=%s, Address=%s, Port=%d, Tags=%v",
					i, reg.ID, reg.ServiceName, reg.Address, reg.Port, reg.Tags)
			}

			registrations = healthyRegistrations
		}

	}

	return registrations, meta, err
}

func handleServiceLookupError(w dns.ResponseWriter, m *dns.Msg, ctx context.Context, namespace string) (int, error) {
	m.Rcode = dns.RcodeSuccess
	err := w.WriteMsg(m)

	if err != nil {
		log.Errorf("Failed to write error response: %v", err)
	} else {
		log.Warningf("Service lookup error response sent: namespace=%s", namespace)
	}

	requestFailedCount.WithLabelValues(metrics.WithServer(ctx), namespace).Inc()
	return dns.RcodeServerFailure, err
}

func addServiceResponses(m *dns.Msg, svcRegistrations []*api.ServiceRegistration, header dns.RR_Header, qtype uint16, originalQName string, ttl uint32, baseSuffix string) error {
	for _, s := range svcRegistrations {
		addr := net.ParseIP(s.Address)
		if addr == nil {
			return fmt.Errorf("error parsing IP address")
		}

		switch qtype {
		case dns.TypeA:
			if addr.To4() == nil {
				continue
			}
			addARecord(m, header, addr)
		case dns.TypeAAAA:
			if addr.To4() != nil {
				continue
			}
			addAAAARecord(m, header, addr)
		case dns.TypeSRV:
			// TODO:  这里应该用 svcRegistrations 中的 IP 对应的 node域名。。 用 s.NodeID,并在 dns svc 里注册 nodeid 的服务
			aname := originalQName
			// if needSrvA {
			// 	aname = s.Address
			// } else {
			for _, tag := range s.Tags {
				if strings.HasPrefix(tag, "SRVANAME:") {
					aname = strings.TrimPrefix(tag, "SRVANAME:") + "." + baseSuffix
					break
				}
			}
			// }
			err := addSRVRecord(m, s, header, aname, addr, ttl)
			if err != nil {
				return err
			}
		default:
			m.Rcode = dns.RcodeNotImplemented
			return fmt.Errorf("query type not implemented")
		}
	}
	return nil
}

func handleResponseError(n Nomad, w dns.ResponseWriter, m *dns.Msg, originalQName string, ttl uint32, ctx context.Context, namespace string, err error) (int, error) {
	if err != nil {
		m.Rcode = dns.RcodeServerFailure
	} else {
		m.Rcode = dns.RcodeNameError
	}
	// m.Answer = append(m.Answer, )
	// createSOARecord(originalQName, ttl, n.Zone)

	log.Warningf("Response error: qname=%s, namespace=%s, error=%v", originalQName, namespace, err)

	if writeErr := w.WriteMsg(m); writeErr != nil {
		log.Errorf("Failed to write error message: %v", writeErr)
		return dns.RcodeServerFailure, fmt.Errorf("write message error: %w", writeErr)
	}

	requestFailedCount.WithLabelValues(metrics.WithServer(ctx), namespace).Inc()

	return dns.RcodeSuccess, err
}
