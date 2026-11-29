//go:build windows

package platform

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/AlkhHady/WinNyx/internal/model"
	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

const rpcEChangedMode = 0x80010106

func withCOM(ctx context.Context, fn func() error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}

	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED)
		shouldUninit := true
		if err != nil {
			var oleErr *ole.OleError
			if errors.As(err, &oleErr) && uint32(oleErr.Code()) == rpcEChangedMode {
				// Thread already holds an STA apartment; leave apartment teardown to owner.
				shouldUninit = false
			} else {
				done <- err
				return
			}
		}
		if shouldUninit {
			defer ole.CoUninitialize()
		}

		done <- fn()
	}()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func CollectScheduledTasks(ctx context.Context) ([]model.ScheduledTaskInfo, []model.CollectionError) {
	var tasks []model.ScheduledTaskInfo
	var errs []model.CollectionError

	err := withCOM(ctx, func() error {
		unknown, err := oleutil.CreateObject("Schedule.Service")
		if err != nil {
			return err
		}
		defer unknown.Release()

		service, err := unknown.QueryInterface(ole.IID_IDispatch)
		if err != nil {
			return err
		}
		defer service.Release()

		res, err := oleutil.CallMethod(service, "Connect")
		if err != nil {
			return err
		}
		res.Clear()

		rootVar, err := oleutil.CallMethod(service, "GetFolder", `\`)
		if err != nil {
			return err
		}
		defer rootVar.Clear()

		rootFolder := rootVar.ToIDispatch()
		if rootFolder == nil {
			return errors.New("failed to acquire root TaskFolder")
		}
		walkTaskFolder(ctx, rootFolder, 0, &tasks, &errs)
		return nil
	})

	if err != nil {
		errs = append(errs, classifyPlatformError("host.tasks", "Schedule.Service", err))
	}
	return tasks, errs
}

func walkTaskFolder(ctx context.Context, folder *ole.IDispatch, depth int, tasks *[]model.ScheduledTaskInfo, errs *[]model.CollectionError) {
	if ctx.Err() != nil || depth > 16 {
		return
	}

	readTasksInFolder(ctx, folder, tasks, errs)

	subVar, err := oleutil.CallMethod(folder, "GetFolders", int32(0))
	if err != nil {
		*errs = append(*errs, classifyPlatformError("host.tasks", "GetFolders", err))
		return
	}
	defer subVar.Clear()

	subFolders := subVar.ToIDispatch()
	if subFolders == nil {
		return
	}

	_ = oleutil.ForEach(subFolders, func(v *ole.VARIANT) error {
		defer v.Clear()
		sub := v.ToIDispatch()
		if sub != nil {
			walkTaskFolder(ctx, sub, depth+1, tasks, errs)
		}
		return nil
	})
}

func readTasksInFolder(ctx context.Context, folder *ole.IDispatch, tasks *[]model.ScheduledTaskInfo, errs *[]model.CollectionError) {
	tasksVar, err := oleutil.CallMethod(folder, "GetTasks", int32(1))
	if err != nil {
		*errs = append(*errs, classifyPlatformError("host.tasks", "GetTasks", err))
		return
	}
	defer tasksVar.Clear()

	taskColl := tasksVar.ToIDispatch()
	if taskColl == nil {
		return
	}

	_ = oleutil.ForEach(taskColl, func(v *ole.VARIANT) error {
		defer v.Clear()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		tDisp := v.ToIDispatch()
		if tDisp == nil {
			return nil
		}
		if info, ok := extractTaskInfo(tDisp); ok {
			*tasks = append(*tasks, info)
		}
		return nil
	})
}

func extractTaskInfo(task *ole.IDispatch) (model.ScheduledTaskInfo, bool) {
	var info model.ScheduledTaskInfo

	if v, err := oleutil.GetProperty(task, "Name"); err == nil {
		info.Name = v.ToString()
		v.Clear()
	}
	if v, err := oleutil.GetProperty(task, "Path"); err == nil {
		info.Path = v.ToString()
		v.Clear()
	}
	if v, err := oleutil.GetProperty(task, "Enabled"); err == nil {
		if b, ok := v.Value().(bool); ok {
			info.Enabled = b
		}
		v.Clear()
	}
	if v, err := oleutil.GetProperty(task, "State"); err == nil {
		info.Status = taskStateName(variantInt(v))
		v.Clear()
	}

	defVar, err := oleutil.GetProperty(task, "Definition")
	if err != nil {
		return info, info.Name != "" || info.Path != ""
	}
	defer defVar.Clear()

	def := defVar.ToIDispatch()
	if def == nil {
		return info, info.Name != ""
	}

	if pVar, err := oleutil.GetProperty(def, "Principal"); err == nil {
		if pDisp := pVar.ToIDispatch(); pDisp != nil {
			if uid, err := oleutil.GetProperty(pDisp, "UserId"); err == nil {
				info.RunAs = uid.ToString()
				uid.Clear()
			}
			if info.RunAs == "" {
				if gid, err := oleutil.GetProperty(pDisp, "GroupId"); err == nil {
					info.RunAs = gid.ToString()
					gid.Clear()
				}
			}
		}
		pVar.Clear()
	}

	if actVar, err := oleutil.GetProperty(def, "Actions"); err == nil {
		if actColl := actVar.ToIDispatch(); actColl != nil {
			var actions []string
			var args []string
			_ = oleutil.ForEach(actColl, func(av *ole.VARIANT) error {
				defer av.Clear()
				aDisp := av.ToIDispatch()
				if aDisp == nil {
					return nil
				}
				if tVar, err := oleutil.GetProperty(aDisp, "Type"); err == nil {
					actType := variantInt(tVar)
					tVar.Clear()
					if actType == 0 {
						if pathVar, err := oleutil.GetProperty(aDisp, "Path"); err == nil {
							if p := strings.TrimSpace(pathVar.ToString()); p != "" {
								actions = append(actions, p)
							}
							pathVar.Clear()
						}
						if argVar, err := oleutil.GetProperty(aDisp, "Arguments"); err == nil {
							if a := strings.TrimSpace(argVar.ToString()); a != "" {
								args = append(args, a)
							}
							argVar.Clear()
						}
					}
				}
				return nil
			})
			info.Action = strings.Join(actions, "; ")
			info.Arguments = strings.Join(args, "; ")
		}
		actVar.Clear()
	}

	if trigVar, err := oleutil.GetProperty(def, "Triggers"); err == nil {
		if trigColl := trigVar.ToIDispatch(); trigColl != nil {
			_ = oleutil.ForEach(trigColl, func(tv *ole.VARIANT) error {
				defer tv.Clear()
				tDisp := tv.ToIDispatch()
				if tDisp == nil {
					return nil
				}
				if tVar, err := oleutil.GetProperty(tDisp, "Type"); err == nil {
					info.Triggers = append(info.Triggers, taskTriggerName(variantInt(tVar)))
					tVar.Clear()
				}
				return nil
			})
		}
		trigVar.Clear()
	}

	return info, info.Name != "" || info.Path != ""
}

func QueryFirewallProfilesCOM(ctx context.Context) ([]model.FirewallProfile, error) {
	type fwDef struct {
		name string
		mask int32
	}
	defs := []fwDef{
		{name: "Domain", mask: 1},
		{name: "Private", mask: 2},
		{name: "Public", mask: 4},
	}

	var profiles []model.FirewallProfile
	err := withCOM(ctx, func() error {
		unknown, err := oleutil.CreateObject("HNetCfg.FwPolicy2")
		if err != nil {
			return err
		}
		defer unknown.Release()

		fw, err := unknown.QueryInterface(ole.IID_IDispatch)
		if err != nil {
			return err
		}
		defer fw.Release()

		for _, d := range defs {
			prof := model.FirewallProfile{
				Name:   d.name,
				Source: "COM:INetFwPolicy2",
			}
			if v, err := oleutil.GetProperty(fw, "FirewallEnabled", d.mask); err == nil {
				if b, ok := v.Value().(bool); ok {
					prof.Enabled = &b
				}
				v.Clear()
			}
			if v, err := oleutil.GetProperty(fw, "DefaultInboundAction", d.mask); err == nil {
				prof.DefaultInboundAction = fwActionName(variantInt(v))
				v.Clear()
			}
			if v, err := oleutil.GetProperty(fw, "DefaultOutboundAction", d.mask); err == nil {
				prof.DefaultOutboundAction = fwActionName(variantInt(v))
				v.Clear()
			}
			profiles = append(profiles, prof)
		}
		return nil
	})
	return profiles, err
}

func QueryDefenderWMICOM(ctx context.Context) (*model.DefenderConfig, error) {
	var cfg model.DefenderConfig
	var found bool

	err := withCOM(ctx, func() error {
		unknown, err := oleutil.CreateObject("WbemScripting.SWbemLocator")
		if err != nil {
			return err
		}
		defer unknown.Release()

		locator, err := unknown.QueryInterface(ole.IID_IDispatch)
		if err != nil {
			return err
		}
		defer locator.Release()

		svcVar, err := oleutil.CallMethod(locator, "ConnectServer", ".", `root\Microsoft\Windows\Defender`)
		if err != nil {
			return err
		}
		defer svcVar.Clear()

		svc := svcVar.ToIDispatch()
		if svc == nil {
			return errors.New("failed to acquire Defender WMI service")
		}

		resVar, err := oleutil.CallMethod(svc, "ExecQuery", "SELECT AMServiceEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, IsTamperProtected FROM MSFT_MpComputerStatus")
		if err != nil {
			return err
		}
		defer resVar.Clear()

		res := resVar.ToIDispatch()
		if res == nil {
			return nil
		}

		_ = oleutil.ForEach(res, func(v *ole.VARIANT) error {
			defer v.Clear()
			obj := v.ToIDispatch()
			if obj == nil {
				return nil
			}
			found = true
			cfg.Source = "WMI:MSFT_MpComputerStatus"
			cfg.ServiceRunning = getDispBool(obj, "AMServiceEnabled")
			cfg.RealTimeProtection = getDispBool(obj, "RealTimeProtectionEnabled")
			cfg.BehaviorMonitor = getDispBool(obj, "BehaviorMonitorEnabled")
			cfg.IOAVProtection = getDispBool(obj, "IoavProtectionEnabled")
			cfg.TamperProtection = getDispBool(obj, "IsTamperProtected")
			return nil
		})
		return nil
	})

	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return &cfg, nil
}

func getDispBool(disp *ole.IDispatch, prop string) *bool {
	v, err := oleutil.GetProperty(disp, prop)
	if err != nil {
		return nil
	}
	defer v.Clear()
	if b, ok := v.Value().(bool); ok {
		return &b
	}
	return nil
}

func variantInt(v *ole.VARIANT) int64 {
	if v == nil {
		return -1
	}
	return v.Val
}

func taskStateName(state int64) string {
	switch state {
	case 0:
		return "Unknown"
	case 1:
		return "Disabled"
	case 2:
		return "Queued"
	case 3:
		return "Ready"
	case 4:
		return "Running"
	default:
		return fmt.Sprintf("State(%d)", state)
	}
}

func taskTriggerName(t int64) string {
	switch t {
	case 0:
		return "Event"
	case 1:
		return "Time"
	case 2:
		return "Daily"
	case 3:
		return "Weekly"
	case 4:
		return "Monthly"
	case 5:
		return "MonthlyDOW"
	case 6:
		return "Idle"
	case 7:
		return "Registration"
	case 8:
		return "Boot"
	case 9:
		return "Logon"
	case 11:
		return "SessionStateChange"
	default:
		return fmt.Sprintf("Trigger(%d)", t)
	}
}

func fwActionName(v int64) string {
	switch v {
	case 0:
		return "Block"
	case 1:
		return "Allow"
	default:
		return "Unknown"
	}
}

func classifyPlatformError(collectorID, target string, err error) model.CollectionError {
	code := "PLATFORM_ERROR"
	var oleErr *ole.OleError
	if errors.As(err, &oleErr) && uint32(oleErr.Code()) == 0x80070005 {
		code = "ACCESS_DENIED"
	} else if errors.Is(err, context.DeadlineExceeded) {
		code = "TIMEOUT"
	} else if errors.Is(err, context.Canceled) {
		code = "CANCELLED"
	} else if strings.Contains(strings.ToLower(err.Error()), "access is denied") {
		code = "ACCESS_DENIED"
	}

	return model.CollectionError{
		Collector: collectorID,
		Target:    target,
		Code:      code,
		Message:   err.Error(),
		Timestamp: time.Now().UTC(),
	}
}
