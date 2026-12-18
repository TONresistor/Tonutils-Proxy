package transport

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/rs/zerolog/log"
	"github.com/xssnick/tonutils-storage/storage"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type bagInfo struct {
	key        string
	torrent    *storage.Torrent
	downloader storage.TorrentDownloader
	stop       context.CancelFunc
	mx         sync.Mutex
	references int64
	lastUsed   int64
	invalid    bool
	closeOnce  sync.Once
}

func (b *bagInfo) close() {
	b.closeOnce.Do(func() {
		if b.stop != nil {
			b.stop()
		}
		if b.downloader != nil {
			b.downloader.Close()
		}
		if b.torrent != nil {
			b.torrent.Stop()
		}
	})
}

type downloaderResult struct {
	downloader storage.TorrentDownloader
	err        error
}

type bagLoad struct {
	done chan struct{}
}

func createPersistentDownloader(requestCtx, globalCtx context.Context, create func(context.Context) (storage.TorrentDownloader, error)) (storage.TorrentDownloader, context.CancelFunc, error) {
	downloaderCtx, stop := context.WithCancel(globalCtx)
	result := make(chan downloaderResult)
	abandoned := make(chan struct{})
	go func() {
		downloader, err := create(downloaderCtx)
		select {
		case result <- downloaderResult{downloader: downloader, err: err}:
		case <-abandoned:
			if downloader != nil {
				downloader.Close()
			}
		}
	}()

	select {
	case res := <-result:
		if res.err != nil {
			stop()
			return nil, nil, res.err
		}
		if res.downloader == nil {
			stop()
			return nil, nil, errors.New("storage downloader is nil")
		}
		return res.downloader, stop, nil
	case <-requestCtx.Done():
		close(abandoned)
		stop()
		return nil, nil, requestCtx.Err()
	case <-globalCtx.Done():
		close(abandoned)
		stop()
		return nil, nil, globalCtx.Err()
	}
}

func swapRetainedBagLocked(site *siteInfo, next *bagInfo) *bagInfo {
	if site.Actor == next {
		return releaseActor(next)
	}
	previous := site.Actor
	site.Actor = next
	return releaseActor(previous)
}

func (t *Transport) closeBag(bag *bagInfo) {
	if bag == nil {
		return
	}
	bag.close()
	if t.store != nil && bag.torrent != nil {
		t.store.RemoveTorrent(bag.torrent)
	}
}

func (t *Transport) invalidateBag(bag *bagInfo) {
	if bag == nil {
		return
	}

	t.mx.Lock()
	bag.mx.Lock()
	if t.storageBags[bag.key] == bag {
		delete(t.storageBags, bag.key)
	}
	bag.invalid = true
	closeBag := bag.references == 0
	bag.mx.Unlock()
	t.mx.Unlock()

	if closeBag {
		t.closeBag(bag)
	}
}

func (t *Transport) cleanIdleStorageBags(now int64) {
	var expired []*bagInfo

	t.mx.Lock()
	for key, bag := range t.storageBags {
		bag.mx.Lock()
		if !bag.invalid && bag.references == 0 && bag.lastUsed+300 < now {
			bag.invalid = true
			delete(t.storageBags, key)
			expired = append(expired, bag)
		}
		bag.mx.Unlock()
	}
	t.mx.Unlock()

	for _, bag := range expired {
		t.closeBag(bag)
	}
}

func (t *Transport) createStorageBag(ctx context.Context, id []byte, host string) (*bagInfo, error) {
	torrent := storage.NewTorrent("", t.store, t.storageConnector)
	torrent.BagID = id

	if err := t.store.SetTorrent(torrent); err != nil {
		return nil, fmt.Errorf("failed to register storage bag %s, err: %w", host, err)
	}
	if err := torrent.Start(true, false, false); err != nil {
		t.store.RemoveTorrent(torrent)
		return nil, fmt.Errorf("failed to start bag %s, err: %w", host, err)
	}

	downloader, stop, err := createPersistentDownloader(ctx, t.globalCtx, func(downloaderCtx context.Context) (storage.TorrentDownloader, error) {
		return t.storageConnector.CreateDownloader(downloaderCtx, torrent)
	})
	if err != nil {
		torrent.Stop()
		t.store.RemoveTorrent(torrent)
		return nil, fmt.Errorf("failed to create downloader for storage bag of %s, err: %w", host, err)
	}

	return &bagInfo{
		torrent:    torrent,
		downloader: downloader,
		stop:       stop,
	}, nil
}

func (t *Transport) getOrCreateStorageBag(ctx context.Context, id []byte, host string) (*bagInfo, error) {
	key := hex.EncodeToString(id)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		select {
		case <-t.globalCtx.Done():
			return nil, t.globalCtx.Err()
		default:
		}

		t.mx.Lock()
		if t.storageBags == nil {
			t.storageBags = map[string]*bagInfo{}
		}
		if t.storageLoads == nil {
			t.storageLoads = map[string]*bagLoad{}
		}
		if bag := t.storageBags[key]; bag != nil {
			bag.mx.Lock()
			if !bag.invalid {
				bag.references++
				bag.lastUsed = time.Now().Unix()
				bag.mx.Unlock()
				t.mx.Unlock()
				return bag, nil
			}
			bag.mx.Unlock()
		}
		if load := t.storageLoads[key]; load != nil {
			done := load.done
			t.mx.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-t.globalCtx.Done():
				return nil, t.globalCtx.Err()
			}
		}

		load := &bagLoad{done: make(chan struct{})}
		t.storageLoads[key] = load
		t.mx.Unlock()

		create := t.createBagFn
		if create == nil {
			create = t.createStorageBag
		}
		bag, err := create(ctx, id, host)
		if err == nil && bag == nil {
			err = errors.New("storage bag is nil")
		}
		if bag != nil {
			bag.key = key
			bag.lastUsed = time.Now().Unix()
		}

		t.mx.Lock()
		if t.storageLoads[key] == load {
			delete(t.storageLoads, key)
			if err == nil {
				t.storageBags[key] = bag
			}
			close(load.done)
		}
		t.mx.Unlock()
		if err != nil {
			return nil, err
		}
	}
}

func (t *Transport) doTorrent(bag *bagInfo, request *http.Request, si *siteInfo) (*http.Response, error) {
	fileName := strings.TrimPrefix(request.URL.Path, "/")

	if fileName == "" {
		fileName = "index.html"
	}

	if request.Body != nil && request.Body != http.NoBody {
		defer request.Body.Close()
		if _, err := io.Copy(io.Discard, request.Body); err != nil {
			return nil, fmt.Errorf("failed to read request body: %w", err)
		}
	}

	fileInfo, err := bag.torrent.GetFileOffsets(fileName)
	if err != nil {
		return &http.Response{
			Status:        "Not Found",
			StatusCode:    404,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        map[string][]string{},
			ContentLength: 0,
			Trailer:       map[string][]string{},
			Request:       request,
		}, nil
	}

	var typ string
	if strings.Contains(fileName, ".") {
		ext := strings.Split(fileName, ".")
		typ = typeByExtension(ext[len(ext)-1])
	}
	if typ == "" {
		typ = "application/octet-stream"
	}

	var hasRange bool
	var from, to uint64
	if request.Method != http.MethodHead {
		hasRange, from, to, err = t.parseRange(request, fileInfo.Size)
	}
	if err != nil {
		log.Error().Err(err).Msg("invalid range")

		return &http.Response{
			Status:        "Invalid range",
			StatusCode:    416,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"Content-Range": []string{fmt.Sprintf("bytes */%d", fileInfo.Size)}},
			ContentLength: 0,
			Trailer:       map[string][]string{},
			Request:       request,
		}, nil
	}

	httpResp := &http.Response{
		Status:        "OK",
		StatusCode:    http.StatusOK,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        map[string][]string{},
		ContentLength: int64(fileInfo.Size),
		Body:          http.NoBody,
		Trailer:       map[string][]string{},
		Request:       request,
	}

	if hasRange {
		httpResp.StatusCode = http.StatusPartialContent
		httpResp.Status = http.StatusText(http.StatusPartialContent)
		httpResp.ContentLength = int64((to + 1) - from)

		httpResp.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to, fileInfo.Size))
		httpResp.Header.Set("Content-Length", fmt.Sprint((to+1)-from))
	} else {
		httpResp.Header.Set("Content-Length", fmt.Sprint(fileInfo.Size))
		httpResp.Header.Set("Accept-Ranges", "bytes")
	}
	httpResp.Header.Set("Content-Type", typ)

	if request.Method == http.MethodHead {
		return httpResp, nil
	}

	pieces := make([]byte, bag.torrent.Info.PiecesNum())
	piecesMap := make(map[uint32]bool, fileInfo.ToPiece-fileInfo.FromPiece+1)

	var offFrom, offTo uint64 = 0, 0
	for piece := fileInfo.FromPiece; fileInfo.Size > 0 && piece <= fileInfo.ToPiece; piece++ {
		sz := bag.torrent.Info.PieceSize
		if piece == fileInfo.ToPiece {
			sz = fileInfo.ToPieceOffset
		}
		if piece == fileInfo.FromPiece {
			sz -= fileInfo.FromPieceOffset
		}

		offTo += uint64(sz)
		if offTo >= from && offFrom <= to {
			pieces[piece] = 1
			piecesMap[piece] = true
		}
		offFrom = offTo
	}

	if len(piecesMap) > 0 {
		fetch := storage.NewPreFetcher(request.Context(), bag.torrent, func(event storage.Event) {}, 64, pieces)
		stream := newDataStreamer()
		httpResp.Body = stream

		go func() {
			defer fetch.Stop()

			err := t.proxyOrdered(request.Context(), fileInfo, piecesMap, fetch, stream, si, bag.torrent.Info.PieceSize, from, to)
			if err != nil {
				_ = stream.Close()
				if !errors.Is(err, context.Canceled) {
					log.Error().Err(err).Msg("download ordered err")
				}
				return
			}
			stream.Finish()
		}()
	}

	return httpResp, nil
}

func (t *Transport) proxyOrdered(ctx context.Context, file *storage.FileInfo,
	piecesMap map[uint32]bool, fetch *storage.PreFetcher, stream *dataStreamer, si *siteInfo,
	pieceSz uint32, from, to uint64) error {
	var err error
	var currentPieceId uint32
	var currentPiece []byte

	notEmptyFile := file.FromPiece != file.ToPiece || file.FromPieceOffset != file.ToPieceOffset
	if notEmptyFile {
		var toOff uint64
		var wasFirst bool
		for piece := file.FromPiece; piece <= file.ToPiece; piece++ {
			sz := pieceSz
			if piece == file.ToPiece {
				sz = file.ToPieceOffset
			}
			if piece == file.FromPiece {
				sz -= file.FromPieceOffset
			}
			toOff += uint64(sz)

			if !piecesMap[piece] {
				continue
			}

			if piece != currentPieceId || currentPiece == nil {
				if currentPiece != nil {
					fetch.Free(currentPieceId)
				}

				atomic.StoreInt64(&si.LastUsed, time.Now().Unix())

				currentPiece, _, err = fetch.WaitGet(ctx, piece)
				if err != nil {
					return fmt.Errorf("failed to download piece %d: %w", piece, err)
				}

				currentPieceId = piece
			}
			part := currentPiece
			if piece == file.ToPiece {
				part = part[:file.ToPieceOffset]
			}
			if piece == file.FromPiece {
				part = part[file.FromPieceOffset:]
			}

			toOffIdx := toOff - 1
			if toOffIdx > to {
				diff := toOffIdx - to
				part = part[:len(part)-int(diff)]
			}

			fromOff := toOff - uint64(sz)
			if !wasFirst && from > fromOff {
				part = part[from-fromOff:]
			}
			wasFirst = true

			_, err = stream.Write(part)
			if err != nil {
				return fmt.Errorf("failed to write piece %d: %w", piece, err)
			}
		}
	}
	if err != nil {
		return err
	}

	if currentPiece != nil {
		fetch.Free(currentPieceId)
	}
	return nil
}

func (t *Transport) parseRange(request *http.Request, size uint64) (hasRange bool, from uint64, to uint64, err error) {
	// Ignore Range on empty files: there is no byte offset or stream to return.
	if size == 0 {
		return false, 0, 0, nil
	}
	max := size - 1
	rng := request.Header.Get("Range")
	if len(rng) > 6 && strings.HasPrefix(rng, "bytes=") {
		ranges := strings.SplitN(rng[6:], ",", 2)
		if len(ranges) > 1 {
			return false, 0, 0, fmt.Errorf("multiple ranges not supported")
		}

		rngArr := strings.SplitN(ranges[0], "-", 2)
		if len(rngArr) != 2 {
			return false, 0, 0, fmt.Errorf("invalid range format")
		}

		if rngArr[0] == "" {
			length, parseErr := strconv.ParseUint(rngArr[1], 10, 64)
			if parseErr != nil || length == 0 {
				return false, 0, 0, fmt.Errorf("invalid suffix range")
			}
			if length > size {
				length = size
			}
			return true, size - length, max, nil
		}

		if rngArr[0] != "" {
			from, err = strconv.ParseUint(rngArr[0], 10, 64)
			if err != nil {
				return false, 0, 0, err
			}
			if from > max {
				return false, 0, 0, fmt.Errorf("invalid from range, over max")
			}
		}

		if rngArr[1] != "" {
			to, err = strconv.ParseUint(rngArr[1], 10, 64)
			if err != nil {
				return false, 0, 0, err
			}

			if to > max {
				to = max
			}
		} else {
			to = max
		}

		if from > to {
			return false, 0, 0, fmt.Errorf("invalid range, from > to (%d > %d)", from, to)
		}
		return true, from, to, nil
	}
	return false, 0, max, nil
}
