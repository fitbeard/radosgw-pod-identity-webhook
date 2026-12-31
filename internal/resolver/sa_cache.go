package resolver

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
)

// SAStore fetches ServiceAccounts, typically backed by an informer cache.
type SAStore interface {
	Get(ctx context.Context, namespace, name string) (*corev1.ServiceAccount, error)
	HasSynced() bool
}

// InformerSAStore implements SAStore using a SharedIndexInformer with an optional
// bounded Kubernetes API fallback for newly created ServiceAccounts not yet in cache.
type InformerSAStore struct {
	lister      corev1listers.ServiceAccountLister
	synced      cache.InformerSynced
	client      kubernetes.Interface
	gracePeriod time.Duration
	onFallback  func()
	logger      *slog.Logger
}

// NewInformerSAStore registers a ServiceAccount informer on factory and returns an InformerSAStore.
func NewInformerSAStore(
	factory informers.SharedInformerFactory,
	client kubernetes.Interface,
	gracePeriod time.Duration,
	onFallback func(),
	logger *slog.Logger,
) *InformerSAStore {
	saInformer := factory.Core().V1().ServiceAccounts()
	return &InformerSAStore{
		lister:      saInformer.Lister(),
		synced:      saInformer.Informer().HasSynced,
		client:      client,
		gracePeriod: gracePeriod,
		onFallback:  onFallback,
		logger:      logger,
	}
}

// HasSynced reports whether the underlying ServiceAccount informer has completed its initial list.
func (s *InformerSAStore) HasSynced() bool {
	return s.synced()
}

// Get retrieves a ServiceAccount from cache, falling back to a direct API GET on NotFound
// when gracePeriod > 0. Returns (nil, nil) if the ServiceAccount does not exist.
func (s *InformerSAStore) Get(ctx context.Context, namespace, name string) (*corev1.ServiceAccount, error) {
	sa, err := s.lister.ServiceAccounts(namespace).Get(name)
	if err == nil {
		return sa, nil
	}
	if !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("cache lookup serviceaccount %s/%s: %w", namespace, name, err)
	}
	if s.gracePeriod <= 0 || s.client == nil {
		return nil, nil
	}

	if s.onFallback != nil {
		s.onFallback()
	}
	fallbackCtx, cancel := context.WithTimeout(ctx, s.gracePeriod)
	defer cancel()

	sa, err = s.client.CoreV1().ServiceAccounts(namespace).Get(fallbackCtx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("api fallback serviceaccount %s/%s: %w", namespace, name, err)
	}
	if s.logger != nil {
		s.logger.Debug("resolved serviceaccount via API fallback", "namespace", namespace, "serviceaccount", name)
	}
	return sa, nil
}

// RoleMapWatcher watches a single ConfigMap in a single namespace and updates RoleMapStore.
type RoleMapWatcher struct {
	factory informers.SharedInformerFactory
	synced  cache.InformerSynced
}

// NewRoleMapWatcher sets up a scoped ConfigMap informer targeting namespace/name.
func NewRoleMapWatcher(
	client kubernetes.Interface,
	namespace, name, key string,
	store *RoleMapStore,
	onUpdate func(count int),
	onError func(),
	logger *slog.Logger,
) (*RoleMapWatcher, error) {
	factory := informers.NewSharedInformerFactoryWithOptions(
		client,
		5*time.Minute,
		informers.WithNamespace(namespace),
		informers.WithTweakListOptions(func(opts *metav1.ListOptions) {
			opts.FieldSelector = fields.OneTermEqualSelector("metadata.name", name).String()
		}),
	)

	cmInformer := factory.Core().V1().ConfigMaps().Informer()
	handle := func(obj any) {
		cm, ok := obj.(*corev1.ConfigMap)
		if !ok {
			return
		}
		count, err := store.UpdateFromConfigMap(cm, key)
		if err != nil {
			if logger != nil {
				logger.Error("failed to reload role-map configmap; keeping last known good state",
					"namespace", namespace, "name", name, "key", key, "error", err)
			}
			if onError != nil {
				onError()
			}
			return
		}
		if logger != nil {
			logger.Info("reloaded role-map configmap",
				"namespace", namespace, "name", name, "entries", count)
		}
		if onUpdate != nil {
			onUpdate(count)
		}
	}

	if _, err := cmInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: handle,
		UpdateFunc: func(_, newObj any) {
			handle(newObj)
		},
		DeleteFunc: func(_ any) {
			store.Clear()
			if logger != nil {
				logger.Warn("role-map configmap deleted; cleared mappings",
					"namespace", namespace, "name", name)
			}
			if onUpdate != nil {
				onUpdate(0)
			}
		},
	}); err != nil {
		return nil, fmt.Errorf("register role-map event handler: %w", err)
	}

	return &RoleMapWatcher{
		factory: factory,
		synced:  cmInformer.HasSynced,
	}, nil
}

// Start begins watching the ConfigMap until stopCh is closed.
func (w *RoleMapWatcher) Start(stopCh <-chan struct{}) {
	w.factory.Start(stopCh)
}

// HasSynced reports whether the initial ConfigMap sync has completed.
func (w *RoleMapWatcher) HasSynced() bool {
	return w.synced()
}
